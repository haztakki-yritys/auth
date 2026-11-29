<?php

declare(strict_types=1);

namespace Haztakki\Auth;

use Haztakki\Auth\Contracts\Home;
use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\PasskeyChange;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\AuthEmailService;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Support\RouteHome;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\ServiceProvider;
use Laravel\Passkeys\Contracts\PasskeyLoginResponse;
use Laravel\Passkeys\Events\PasskeyDeleted;
use Laravel\Passkeys\Events\PasskeyRegistered;
use Laravel\Passkeys\Passkeys;

class AuthServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom($this->packagePath('config/haztakki-auth.php'), 'haztakki-auth');

        $this->app->bind(Home::class, $this->home(...));
        $this->app->bind(SmsTransport::class, fn (): SmsTransport => App::make(AuthConfig::ensureSubclass(Config::get('haztakki-auth.sms.transport'), SmsTransport::class, 'sms.transport')));

        $this->ignorePasskeyRoutes();
    }

    public function boot(): void
    {
        $this->configurePublishing();
        $this->configureViews();
        $this->configureMorphMap();
        $this->configureAuthEmails();
        $this->configurePasskeys();
        $this->configureDeviceSessions();
    }

    protected function configurePublishing(): void
    {
        if (! $this->app->runningInConsole()) {
            return;
        }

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

    /**
     * Runs just before any provider boots, because laravel/passkeys loads
     * its routes when it boots, which may be before this provider boots.
     */
    protected function ignorePasskeyRoutes(): void
    {
        $this->app->booting(function (): void {
            if (! Feature::Passkeys->isEnabled()) {
                Passkeys::ignoreRoutes();
            }
        });
    }

    /**
     * The "home" config is either a route name or a class
     * that implements the Home contract.
     */
    protected function home(): Home
    {
        $home = AuthConfig::string('home');

        return is_a($home, Home::class, true) ? App::make($home) : new RouteHome($home);
    }

    protected function configureViews(): void
    {
        $this->loadViewsFrom($this->packagePath('resources/views'), 'haztakki-auth');
    }

    protected function configureMorphMap(): void
    {
        $morphMap = Config::get('haztakki-auth.morph_map') ?? $this->defaultMorphMap();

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
            'recognised_device' => AuthConfig::recognisedDeviceModel(),
        ];
    }

    protected function configureAuthEmails(): void
    {
        if (AuthConfig::boolean('mail.customise_verify_email')) {
            VerifyEmail::createUrlUsing($this->verificationUrl(...));
            VerifyEmail::toMailUsing($this->verifyEmailMessage(...));
        }

        if (AuthConfig::boolean('mail.customise_reset_password')) {
            ResetPassword::toMailUsing($this->resetPasswordMessage(...));
        }
    }

    /**
     * The models are set even when passkeys are off, so laravel/passkeys'
     * migration still finds the user model if the app publishes it.
     */
    protected function configurePasskeys(): void
    {
        Passkeys::useUserModel(AuthConfig::userModel());
        Passkeys::usePasskeyModel(AuthConfig::passkeyModel());

        if (! Feature::Passkeys->isEnabled()) {
            return;
        }

        $this->app->singleton(PasskeyLoginResponse::class, AuthConfig::ensureSubclass(Config::get('haztakki-auth.passkeys.login_response'), PasskeyLoginResponse::class, 'passkeys.login_response'));

        if (AuthConfig::boolean('passkeys.notify_changes')) {
            Event::listen(PasskeyRegistered::class, $this->notifyPasskeyAdded(...));
            Event::listen(PasskeyDeleted::class, $this->notifyPasskeyRemoved(...));
        }
    }

    protected function configureDeviceSessions(): void
    {
        if (! Feature::DeviceSessions->isEnabled()) {
            return;
        }

        Event::listen(Logout::class, $this->releaseDeviceSession(...));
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

    protected function notifyPasskeyAdded(PasskeyRegistered $event): void
    {
        if ($event->user instanceof User) {
            $event->user->notify(AuthConfig::notification('passkey_changed', $event->passkey->name, PasskeyChange::Added));
        }
    }

    protected function notifyPasskeyRemoved(PasskeyDeleted $event): void
    {
        if ($event->user instanceof User) {
            $event->user->notify(AuthConfig::notification('passkey_changed', $event->passkey->name, PasskeyChange::Removed));
        }
    }

    protected function releaseDeviceSession(Logout $event): void
    {
        if ($event->user instanceof User) {
            App::make(DeviceSessionService::class)->release($event->user, Session::getId());
        }
    }

    protected function packagePath(string $path): string
    {
        return dirname(__DIR__) . '/' . $path;
    }
}
