<?php

declare(strict_types=1);

namespace Haztakki\Auth;

use Haztakki\Auth\Console\DeleteAccountsCommand;
use Haztakki\Auth\Console\PruneCommand;
use Haztakki\Auth\Contracts\RedirectAfterSignIn;
use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Events\SecurityActivity;
use Haztakki\Auth\Http\Middleware\RequireSecondFactor;
use Haztakki\Auth\Listeners\HandleSignIn;
use Haztakki\Auth\Listeners\HandleSignOut;
use Haztakki\Auth\Listeners\LogSecurityActivity;
use Haztakki\Auth\Listeners\NotifyPasskeyChanged;
use Haztakki\Auth\Listeners\RevokeInvitation;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\AuthEmailService;
use Haztakki\Auth\Support\AppGuard;
use Haztakki\Auth\Support\RedirectToRoute;
use Illuminate\Auth\Events\CurrentDeviceLogout;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Auth\Events\Verified;
use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;
use Laravel\Passkeys\Contracts\PasskeyConfirmationResponse as PasskeyConfirmationResponseContract;
use Laravel\Passkeys\Contracts\PasskeyLoginResponse;
use Laravel\Passkeys\Contracts\PasskeyUser;
use Laravel\Passkeys\Events\PasskeyDeleted;
use Laravel\Passkeys\Events\PasskeyRegistered;
use Laravel\Passkeys\Passkeys;

class AuthServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfig();

        $this->app->bind(RedirectAfterSignIn::class, $this->home(...));
        $this->app->bind(SmsTransport::class, fn (): SmsTransport => App::make(AuthConfig::subclass('sms.transport', SmsTransport::class)));

        $this->app->singleton(AppGuard::class, fn (): AppGuard => new AppGuard(Config::string('auth.defaults.guard')));

        $this->configurePasskeyRoutes();
    }

    public function boot(): void
    {
        $this->configurePublishing();
        $this->configureViews();
        $this->configureMorphMap();
        $this->configureAuthEmails();
        $this->configurePasskeys();
        $this->configureSignInListeners();
        $this->configureSecurityLog();

        $this->app->booted(fn (): AppGuard => $this->app->make(AppGuard::class));
    }

    protected function mergeConfig(): void
    {
        if ($this->app->configurationIsCached()) {
            return;
        }

        $config = $this->app->make('config');

        $config->set('haztakki-auth', $this->mergeSettings(
            require $this->packagePath('config/haztakki-auth.php'),
            (array) $config->get('haztakki-auth', []),
        ));
    }

    /**
     * @param  array<array-key, mixed>  $defaults
     * @param  array<array-key, mixed>  $settings
     * @return array<array-key, mixed>
     */
    protected function mergeSettings(array $defaults, array $settings, string $path = ''): array
    {
        foreach ($settings as $key => $value) {
            $keyPath = ltrim($path . '.' . $key, '.');

            $defaults[$key] = is_array($value) && is_array($defaults[$key] ?? null) && ! array_is_list($value) && ! in_array($keyPath, ['remember.choices_in_minutes', 'morph_map'], true)
                ? $this->mergeSettings($defaults[$key], $value, $keyPath)
                : $value;
        }

        return $defaults;
    }

    protected function configurePublishing(): void
    {
        if (! $this->app->runningInConsole()) {
            return;
        }

        $this->commands([
            DeleteAccountsCommand::class,
            PruneCommand::class,
        ]);

        $this->publishes([
            $this->packagePath('config/haztakki-auth.php') => $this->app->configPath('haztakki-auth.php'),
        ], 'haztakki-auth-config');

        $this->publishesMigrations([
            $this->packagePath('database/migrations') => $this->app->databasePath('migrations'),
        ], 'haztakki-auth-migrations');

        $this->publishes([
            $this->packagePath('resources/views') => $this->app->resourcePath('views/vendor/haztakki-auth'),
        ], 'haztakki-auth-views');
    }

    protected function configurePasskeyRoutes(): void
    {
        // laravel/passkeys registers its routes when it boots, which can be before this provider boots.
        $this->app->booting(function (): void {
            if (! Feature::Passkeys->isEnabled()) {
                Passkeys::ignoreRoutes();
            }

            // A passkey confirms identity as a second factor, so adding one needs one too.
            if (Config::get('passkeys.management_middleware', ['password.confirm']) === ['password.confirm']) {
                Config::set('passkeys.management_middleware', [RequireSecondFactor::class]);
            }
        });
    }

    protected function home(): RedirectAfterSignIn
    {
        $home = AuthConfig::string('home');

        return is_a($home, RedirectAfterSignIn::class, true) ? App::make($home) : new RedirectToRoute($home);
    }

    protected function configureViews(): void
    {
        $this->loadViewsFrom($this->packagePath('resources/views'), 'haztakki-auth');
    }

    protected function configureMorphMap(): void
    {
        $morphMap = AuthConfig::value('morph_map') ?? $this->defaultMorphMap();

        if (is_array($morphMap) && $morphMap !== []) {
            Relation::morphMap($morphMap);
        }
    }

    /**
     * @return array<string, class-string>
     */
    protected function defaultMorphMap(): array
    {
        return [
            'device_session' => AuthConfig::deviceSessionModel(),
            'one_time_code' => AuthConfig::oneTimeCodeModel(),
            'passkey' => AuthConfig::passkeyModel(),
            'recognised_device' => AuthConfig::recognisedDeviceModel(),
            'security_event' => AuthConfig::securityEventModel(),
        ];
    }

    protected function configureAuthEmails(): void
    {
        VerifyEmail::createUrlUsing($this->verificationUrl(...));
        ResetPassword::createUrlUsing(fn (User $notifiable, string $token): string => App::make(AuthEmailService::class)->resetUrl($notifiable, $token));

        if (AuthConfig::boolean('mail.customise_verify_email')) {
            VerifyEmail::toMailUsing($this->verifyEmailMessage(...));
        }

        if (AuthConfig::boolean('mail.customise_reset_password')) {
            ResetPassword::toMailUsing($this->resetPasswordMessage(...));
        }
    }

    protected function configurePasskeys(): void
    {
        $userModel = AuthConfig::configuredUserModel();

        if ($userModel !== null && is_a($userModel, PasskeyUser::class, true)) {
            Passkeys::useUserModel($userModel);
        }

        Passkeys::usePasskeyModel(AuthConfig::passkeyModel());

        if (! Feature::Passkeys->isEnabled()) {
            return;
        }

        $this->app->singleton(PasskeyLoginResponse::class, AuthConfig::subclass('passkeys.login_response', PasskeyLoginResponse::class));
        $this->app->singleton(PasskeyConfirmationResponseContract::class, AuthConfig::subclass('passkeys.confirmation_response', PasskeyConfirmationResponseContract::class));

        if (AuthConfig::boolean('passkeys.notify_changes')) {
            Event::listen([PasskeyRegistered::class, PasskeyDeleted::class], NotifyPasskeyChanged::class);
        }
    }

    protected function configureSignInListeners(): void
    {
        Event::listen(Login::class, HandleSignIn::class);
        Event::listen([Logout::class, CurrentDeviceLogout::class], HandleSignOut::class);
        Event::listen(PasswordReset::class, RevokeInvitation::class);
    }

    protected function configureSecurityLog(): void
    {
        if (! Feature::SecurityLog->isEnabled()) {
            return;
        }

        Event::listen([SecurityActivity::class, Failed::class, PasswordReset::class, Verified::class, PasskeyRegistered::class, PasskeyDeleted::class], LogSecurityActivity::class);
    }

    protected function verificationUrl(User $notifiable): string
    {
        return App::make(AuthEmailService::class)->verificationUrl($notifiable);
    }

    protected function verifyEmailMessage(User $notifiable, string $url): MailMessage
    {
        return App::make(AuthEmailService::class)->verifyEmailMessage($notifiable, $url);
    }

    protected function resetPasswordMessage(User $notifiable, string $token): MailMessage
    {
        return App::make(AuthEmailService::class)->resetPasswordMessage($notifiable, $token);
    }

    protected function packagePath(string $path): string
    {
        return dirname(__DIR__) . '/' . $path;
    }
}
