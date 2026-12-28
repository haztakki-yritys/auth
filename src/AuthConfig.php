<?php

declare(strict_types=1);

namespace Haztakki\Auth;

use Haztakki\Auth\Contracts\Identifier;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Models\Passkey;
use Haztakki\Auth\Models\ReclaimableEmail;
use Haztakki\Auth\Models\RecognisedDevice;
use Haztakki\Auth\Models\SecurityEvent;
use Haztakki\Auth\Models\SocialAccount;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\ApplicationGuard;
use Haztakki\Auth\Support\Strings;
use Illuminate\Notifications\Notification;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\URL;
use LogicException;
use ReflectionClass;

class AuthConfig
{
    /**
     * @return class-string<User>
     */
    public static function userModel(): string
    {
        return static::ensureSubclass(static::configuredUserModel(), User::class, 'models.user');
    }

    /**
     * @internal
     */
    public static function configuredUserModel(): ?string
    {
        $provider = static::configuredGuardProvider();

        $model = Config::get('haztakki-auth.models.user')
            ?? ($provider !== null ? Config::get('auth.providers.'.$provider.'.model') : null)
            ?? Config::get('auth.providers.users.model');

        return Strings::filled($model);
    }

    public static function guard(): string
    {
        // The default as it was at boot, before an authentication middleware switched it for a request.
        return static::configuredGuard() ?? App::make(ApplicationGuard::class)->name;
    }

    public static function configuredGuard(): ?string
    {
        return Strings::filled(Config::get('haztakki-auth.guard'));
    }

    public static function passwordBroker(): ?string
    {
        $broker = Strings::filled(Config::get('haztakki-auth.password_broker'));

        $provider = static::configuredGuardProvider();

        if ($broker !== null || $provider === null) {
            return $broker;
        }

        $brokers = array_filter(Config::array('auth.passwords', []), fn (mixed $settings): bool => is_array($settings) && ($settings['provider'] ?? null) === $provider);

        $default = Config::get('auth.defaults.passwords');

        if (is_string($default) && array_key_exists($default, $brokers)) {
            return $default;
        }

        $first = array_key_first($brokers);

        return is_string($first) ? $first : throw new LogicException(sprintf('No password broker in config/auth.php uses the [%s] provider of the [%s] guard. Add one, or set [haztakki-auth.password_broker].', $provider, static::guard()));
    }

    /**
     * @return class-string<DeviceSession>
     */
    public static function deviceSessionModel(): string
    {
        return static::subclass('models.device_session', DeviceSession::class);
    }

    /**
     * @return class-string<OneTimeCode>
     */
    public static function oneTimeCodeModel(): string
    {
        return static::subclass('models.one_time_code', OneTimeCode::class);
    }

    /**
     * @return class-string<Passkey>
     */
    public static function passkeyModel(): string
    {
        return static::subclass('models.passkey', Passkey::class);
    }

    /**
     * @return class-string<SocialAccount>
     */
    public static function socialAccountModel(): string
    {
        return static::subclass('models.social_account', SocialAccount::class);
    }

    /**
     * @return class-string<ReclaimableEmail>
     */
    public static function reclaimableEmailModel(): string
    {
        // A configuration published before this setting existed has no value for it.
        return static::ensureSubclass(Config::get('haztakki-auth.models.reclaimable_email') ?? ReclaimableEmail::class, ReclaimableEmail::class, 'models.reclaimable_email');
    }

    /**
     * @return class-string<SecurityEvent>
     */
    public static function securityEventModel(): string
    {
        return static::subclass('models.security_event', SecurityEvent::class);
    }

    /**
     * @return class-string<RecognisedDevice>
     */
    public static function recognisedDeviceModel(): string
    {
        return static::subclass('models.recognised_device', RecognisedDevice::class);
    }

    public static function identifier(): Identifier
    {
        $class = static::subclass('identifier', Identifier::class);

        if (! App::bound($class)) {
            App::scoped($class);
        }

        return App::make($class);
    }

    public static function table(string $name): string
    {
        return static::string('tables.'.$name);
    }

    public static function routeName(string $name): string
    {
        return static::string('routes.'.$name);
    }

    /**
     * @param  array<string, mixed>  $parameters
     */
    public static function route(string $name, array $parameters = []): string
    {
        return URL::route(static::routeName($name), $parameters);
    }

    /**
     * @internal
     *
     * @return class-string<Notification>
     */
    public static function notificationClass(string $name): string
    {
        return static::subclass('notifications.'.$name, Notification::class);
    }

    /**
     * @internal
     */
    public static function notification(string $name, mixed ...$arguments): Notification
    {
        return (new ReflectionClass(static::notificationClass($name)))->newInstanceArgs($arguments);
    }

    /**
     * @internal
     */
    public static function string(string $key): string
    {
        return Config::string('haztakki-auth.'.$key);
    }

    /**
     * @internal
     */
    public static function integer(string $key): int
    {
        return Config::integer('haztakki-auth.'.$key);
    }

    /**
     * @internal
     */
    public static function boolean(string $key): bool
    {
        return Config::boolean('haztakki-auth.'.$key);
    }

    /**
     * @internal
     */
    public static function sessionLifetimeInMinutes(): int
    {
        $minutes = Config::get('session.lifetime');

        return is_numeric($minutes) ? (int) $minutes : 120;
    }

    public static function twoFactorIssuer(): string
    {
        return static::nullableString('two_factor.issuer') ?? Config::string('app.name');
    }

    public static function smsSender(): string
    {
        return static::nullableString('sms.sender') ?? Config::string('app.name');
    }

    /**
     * @internal
     */
    public static function nullableString(string $key): ?string
    {
        $value = Config::get('haztakki-auth.'.$key);

        return Strings::filled($value);
    }

    /**
     * @internal
     *
     * @return array<array-key, mixed>
     */
    public static function array(string $key): array
    {
        return Config::array('haztakki-auth.'.$key);
    }

    /**
     * @return array<string, int|null>
     */
    public static function rememberChoices(): array
    {
        $choices = [];

        foreach (static::array('remember.choices_in_minutes') as $name => $minutes) {
            if (Strings::filled($name) === null || ! ($minutes === null || (is_int($minutes) && $minutes > 0))) {
                throw new LogicException('[haztakki-auth.remember.choices_in_minutes] must give each name a number of minutes above zero, or null for forever.');
            }

            $choices[$name] = $minutes;
        }

        return $choices;
    }

    /**
     * @internal
     *
     * @return list<int>
     */
    public static function retryDelays(): array
    {
        return array_values(array_map(intval(...), static::array('mail.retry_delays_in_seconds')));
    }

    public static function mailTimezone(): string
    {
        return static::nullableString('mail.timezone') ?? Config::string('app.timezone', 'UTC');
    }

    /**
     * @internal
     */
    public static function mailTimeFormat(): string
    {
        return static::nullableString('mail.time_format') ?? 'LLLL z';
    }

    /**
     * @internal
     */
    public static function mailDateFormat(): string
    {
        return static::nullableString('mail.date_format') ?? 'LL';
    }

    /**
     * @internal
     *
     * @template TClass of object
     *
     * @param  class-string<TClass>  $parent
     * @return class-string<TClass>
     */
    public static function subclass(string $key, string $parent): string
    {
        return static::ensureSubclass(Config::get('haztakki-auth.'.$key), $parent, $key);
    }

    /**
     * @internal
     */
    public static function value(string $key): mixed
    {
        return Config::get('haztakki-auth.'.$key);
    }

    /**
     * @internal
     */
    public static function nullableInteger(string $key): ?int
    {
        $value = Config::get('haztakki-auth.'.$key);

        return is_numeric($value) ? (int) $value : null;
    }

    protected static function configuredGuardProvider(): ?string
    {
        if (static::configuredGuard() === null) {
            return null;
        }

        $provider = Config::get('auth.guards.'.static::guard().'.provider');

        return is_string($provider) ? $provider : null;
    }

    /**
     * @template TClass of object
     *
     * @param  class-string<TClass>  $parent
     * @return class-string<TClass>
     */
    protected static function ensureSubclass(mixed $class, string $parent, string $key): string
    {
        if (! is_string($class) || ! is_a($class, $parent, true)) {
            throw new LogicException(sprintf('[haztakki-auth.%s] must be a class that extends or implements [%s].', $key, $parent));
        }

        return $class;
    }
}
