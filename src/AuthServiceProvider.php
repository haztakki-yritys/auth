<?php

declare(strict_types=1);

namespace Haztakki\Auth;

use Haztakki\Auth\Actions\StorePasskey;
use Haztakki\Auth\Console\DeleteAccountsCommand;
use Haztakki\Auth\Console\PruneCommand;
use Haztakki\Auth\Console\RevokeTokensCommand;
use Haztakki\Auth\Console\TokenKeyCommand;
use Haztakki\Auth\Console\TokenKeyStatusCommand;
use Haztakki\Auth\Contracts\ChallengeStore;
use Haztakki\Auth\Contracts\RedirectAfterSignIn;
use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\DpopMode;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Events\SecurityActivity;
use Haztakki\Auth\Guards\TokenGuard;
use Haztakki\Auth\Http\Middleware\RequireSecondFactor;
use Haztakki\Auth\Listeners\HandleSignIn;
use Haztakki\Auth\Listeners\HandleSignOut;
use Haztakki\Auth\Listeners\LogSecurityActivity;
use Haztakki\Auth\Listeners\NotifyPasskeyChanged;
use Haztakki\Auth\Listeners\RevokeInvitation;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\AuthEmailService;
use Haztakki\Auth\Services\TokenAuthenticationService;
use Haztakki\Auth\Social\SocialProviderFactory;
use Haztakki\Auth\Support\AndroidOrigin;
use Haztakki\Auth\Support\ApplicationGuard;
use Haztakki\Auth\Support\CacheChallengeStore;
use Haztakki\Auth\Support\Dpop;
use Haztakki\Auth\Support\RecipientLocale;
use Haztakki\Auth\Support\RedirectToRoute;
use Haztakki\Auth\Support\TokenFailure;
use Haztakki\Auth\Support\TokenGuards;
use Haztakki\Auth\Support\TokenKeys;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Auth\Events\CurrentDeviceLogout;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Auth\Events\Verified;
use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Foundation\Exceptions\Handler;
use Illuminate\Foundation\Http\Events\RequestHandled;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\ServiceProvider;
use InvalidArgumentException;
use Laravel\Passkeys\Actions\StorePasskey as BaseStorePasskey;
use Laravel\Passkeys\Contracts\PasskeyConfirmationResponse as PasskeyConfirmationResponseContract;
use Laravel\Passkeys\Contracts\PasskeyLoginResponse;
use Laravel\Passkeys\Contracts\PasskeyUser;
use Laravel\Passkeys\Events\PasskeyDeleted;
use Laravel\Passkeys\Events\PasskeyRegistered;
use Laravel\Passkeys\Passkeys;
use LogicException;
use Throwable;

class AuthServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfiguration();

        $this->app->bind(RedirectAfterSignIn::class, $this->home(...));

        $this->app->bind(ChallengeStore::class, CacheChallengeStore::class);

        $this->app->bind(SmsTransport::class, fn (): SmsTransport => App::make(AuthConfig::subclass('sms.transport', SmsTransport::class)));

        $this->app->singleton(ApplicationGuard::class, fn (): ApplicationGuard => new ApplicationGuard(Config::string('auth.defaults.guard')));

        $this->app->singleton(SocialProviderFactory::class);

        $this->app->bindIf(BaseStorePasskey::class, StorePasskey::class);

        $this->configurePasskeyRoutes();
    }

    public function boot(): void
    {
        RecipientLocale::rememberApplicationLocale(Config::string('app.locale'));

        $this->configurePublishing();

        $this->configureViews();

        $this->configureTranslations();

        $this->configureMorphMap();

        $this->configureAuthEmails();

        $this->configurePasskeys();

        $this->configureSignInListeners();

        $this->configureSecurityLog();

        $this->configureTokens();

        $this->app->booted(fn (): ApplicationGuard => $this->app->make(ApplicationGuard::class));
    }

    protected function mergeConfiguration(): void
    {
        if ($this->app->configurationIsCached()) {
            return;
        }

        $configuration = $this->app->make('config');

        $configuration->set('haztakki-auth', $this->mergeSettings(
            require $this->packagePath('config/haztakki-auth.php'),
            (array) $configuration->get('haztakki-auth', []),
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
            $keyPath = ltrim($path.'.'.$key, '.');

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
            RevokeTokensCommand::class,
            TokenKeyCommand::class,
            TokenKeyStatusCommand::class,
        ]);

        $this->publishes([
            $this->packagePath('config/haztakki-auth.php') => $this->app->configPath('haztakki-auth.php'),
        ], 'haztakki-auth-config');

        $this->publishesMigrations($this->unpublishedMigrations(), 'haztakki-auth-migrations');

        $this->publishes([
            $this->packagePath('resources/views') => $this->app->resourcePath('views/vendor/haztakki-auth'),
        ], 'haztakki-auth-views');

        $this->publishes([
            $this->packagePath('lang') => $this->app->langPath('vendor/haztakki-auth'),
        ], 'haztakki-auth-lang');
    }

    // Laravel gives each published migration a new date, so publishing again would copy those the
    // application already has a second time. Only the ones it doesn't have are offered.
    /**
     * @return array<string, string>
     */
    protected function unpublishedMigrations(): array
    {
        $directory = $this->app->databasePath('migrations');

        $published = array_map($this->migrationName(...), File::glob($directory.'/*.php'));

        return Collection::make(File::glob($this->packagePath('database/migrations/*.php')))
            ->reject(fn (string $path): bool => in_array($this->migrationName($path), $published, true))
            ->mapWithKeys(fn (string $path): array => [$path => $directory.'/'.basename($path)])
            ->all();
    }

    protected function migrationName(string $path): string
    {
        return (string) preg_replace('/^[\d_]+/', '', basename($path));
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

            // laravel/passkeys signs in on its own guard setting, which its routes read as they load. Left
            // at its "web" default, it follows the package's guard, or else the application's default
            // guard, read from the configuration as the ApplicationGuard isn't made until boot ends.
            $configured = AuthConfig::configuredGuard();

            if ($configured !== null || Config::get('passkeys.guard', 'web') === 'web') {
                Config::set('passkeys.guard', $configured ?? Config::string('auth.defaults.guard'));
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

    protected function configureTranslations(): void
    {
        $this->loadTranslationsFrom($this->packagePath('lang'), 'haztakki-auth');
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
            'reclaimable_email' => AuthConfig::reclaimableEmailModel(),
            'recognised_device' => AuthConfig::recognisedDeviceModel(),
            'security_event' => AuthConfig::securityEventModel(),
            'social_account' => AuthConfig::socialAccountModel(),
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

        $this->allowAndroidOrigins();

        $this->app->singleton(PasskeyLoginResponse::class, AuthConfig::subclass('passkeys.login_response', PasskeyLoginResponse::class));

        $this->app->singleton(PasskeyConfirmationResponseContract::class, AuthConfig::subclass('passkeys.confirmation_response', PasskeyConfirmationResponseContract::class));

        if (AuthConfig::boolean('passkeys.notify_changes')) {
            Event::listen([PasskeyRegistered::class, PasskeyDeleted::class], NotifyPasskeyChanged::class);
        }
    }

    // Credential Manager reports an Android application's signing certificate as its origin,
    // so each one listed is allowed beside laravel/passkeys' own origins. A mistyped one
    // is logged and skipped, so only passkeys from that one application stop working.
    protected function allowAndroidOrigins(): void
    {
        $fingerprints = AuthConfig::value('passkeys.android_certificate_fingerprints');

        $fingerprints = is_string($fingerprints) ? explode(',', $fingerprints) : (is_array($fingerprints) ? $fingerprints : []);

        $origins = [];

        foreach ($fingerprints as $fingerprint) {
            try {
                $origins = [...$origins, ...AndroidOrigin::fromFingerprints([$fingerprint])];
            } catch (InvalidArgumentException $exception) {
                Log::warning('[haztakki-auth.passkeys.android_certificate_fingerprints]: '.$exception->getMessage());
            }
        }

        if ($origins === []) {
            return;
        }

        Config::set('passkeys.allowed_origins', array_values(array_unique([...Config::array('passkeys.allowed_origins', []), ...$origins])));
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

    protected function configureTokens(): void
    {
        // The driver is always there, so a token guard left in config/auth.php finds no user rather than throwing.
        Auth::extend(TokenGuard::driver(), function (Application $application, string $name, array $configuration): TokenGuard {
            $provider = Auth::createUserProvider(is_string($configuration['provider'] ?? null) ? $configuration['provider'] : null)
                ?? throw new LogicException(sprintf('The [%s] guard needs a user provider.', $name));

            $guard = new TokenGuard($name, $provider, $application->make('request'), $application->make(TokenAuthenticationService::class));

            $application->refresh('request', $guard, 'setRequest');

            return $guard;
        });

        if (! Feature::ApiTokens->isEnabled()) {
            return;
        }

        $this->callAfterResolving(ExceptionHandler::class, function (ExceptionHandler $handler): void {
            if ($handler instanceof Handler) {
                $handler->renderable(fn (AuthenticationException $exception, Request $request): ?JsonResponse => $this->tokenFailureResponse($exception, $request));
            }
        });

        Event::listen(RequestHandled::class, function (RequestHandled $event): void {
            // Hand every application that signs with DPoP the nonce to use next, so it rarely needs a retry.
            if (Dpop::hasProof($event->request) && TokenKeys::isConfigured()) {
                $event->response->headers->set('DPoP-Nonce', Dpop::nonce());
            }
        });

        $this->warnAboutBearerTokens();
    }

    protected function warnAboutBearerTokens(): void
    {
        if (DpopMode::configured() === DpopMode::Required || $this->app->environment(['local', 'testing']) || ! TokenKeys::isConfigured()) {
            return;
        }

        // Once a day rather than on every request. A cache that can't be reached yet, such as while an image is built, mustn't stop the application booting.
        try {
            if (Cache::add('haztakki-auth.tokens.dpop-warning', true, $this->bearerWarningIntervalInSeconds())) {
                Log::warning('[haztakki-auth.tokens.dpop] is not "required", so new application tokens may be bearer tokens that work for whoever holds a copy.');
            }
        } catch (Throwable) {
            return;
        }
    }

    protected function bearerWarningIntervalInSeconds(): int
    {
        return 60 * 60 * 24;
    }

    protected function tokenFailureResponse(AuthenticationException $exception, Request $request): ?JsonResponse
    {
        $guards = $exception->guards() === [] ? [Auth::getDefaultDriver()] : array_values($exception->guards());

        // A token tried on a route for browsers only leaves the browser's answer alone.
        if (array_intersect($guards, TokenGuards::names()) === []) {
            return null;
        }

        $failure = TokenFailure::for($request);

        if ($failure === null && TokenGuards::onlyTokens($guards)) {
            $failure = TokenFailure::unauthenticated();
        }

        return $failure?->toResponse();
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
        return dirname(__DIR__).'/'.$path;
    }
}
