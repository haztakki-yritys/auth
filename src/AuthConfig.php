<?php

declare(strict_types=1);

namespace Haztakki\Auth;

use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\OneTimeCode;
use Haztakki\Auth\Models\Passkey;
use Haztakki\Auth\Models\RecognisedDevice;
use Haztakki\Auth\Models\User;
use Illuminate\Notifications\Notification;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\URL;
use LogicException;
use ReflectionClass;

/**
 * Reads the haztakki-auth config with the types the package expects.
 */
class AuthConfig
{
    /**
     * @return class-string<User>
     */
    public static function userModel(): string
    {
        $model = Config::get('haztakki-auth.models.user') ?? Config::get('auth.providers.users.model');

        return static::ensureSubclass($model, User::class, 'models.user');
    }

    /**
     * @return class-string<DeviceSession>
     */
    public static function deviceSessionModel(): string
    {
        return static::ensureSubclass(Config::get('haztakki-auth.models.device_session'), DeviceSession::class, 'models.device_session');
    }

    /**
     * @return class-string<OneTimeCode>
     */
    public static function oneTimeCodeModel(): string
    {
        return static::ensureSubclass(Config::get('haztakki-auth.models.one_time_code'), OneTimeCode::class, 'models.one_time_code');
    }

    /**
     * @return class-string<Passkey>
     */
    public static function passkeyModel(): string
    {
        return static::ensureSubclass(Config::get('haztakki-auth.models.passkey'), Passkey::class, 'models.passkey');
    }

    /**
     * @return class-string<RecognisedDevice>
     */
    public static function recognisedDeviceModel(): string
    {
        return static::ensureSubclass(Config::get('haztakki-auth.models.recognised_device'), RecognisedDevice::class, 'models.recognised_device');
    }

    /**
     * Which identifier the package shows outside the app: "id", "uuid" or
     * "sqid". The numeric key is always the internal key.
     */
    public static function identifier(): string
    {
        $identifier = static::string('identifier');

        if (! in_array($identifier, ['id', 'uuid', 'sqid'], true)) {
            throw new LogicException('[haztakki-auth.identifier] must be "id", "uuid" or "sqid".');
        }

        return $identifier;
    }

    public static function table(string $name): string
    {
        return static::string('tables.' . $name);
    }

    public static function routeName(string $name): string
    {
        return static::string('routes.' . $name);
    }

    /**
     * @param  array<string, mixed>  $parameters
     */
    public static function route(string $name, array $parameters = []): string
    {
        return URL::route(static::routeName($name), $parameters);
    }

    /**
     * @return class-string<Notification>
     */
    public static function notificationClass(string $name): string
    {
        return static::ensureSubclass(Config::get('haztakki-auth.notifications.' . $name), Notification::class, 'notifications.' . $name);
    }

    public static function notification(string $name, mixed ...$arguments): Notification
    {
        return (new ReflectionClass(static::notificationClass($name)))->newInstanceArgs($arguments);
    }

    public static function string(string $key): string
    {
        return Config::string('haztakki-auth.' . $key);
    }

    public static function integer(string $key): int
    {
        return Config::integer('haztakki-auth.' . $key);
    }

    public static function boolean(string $key): bool
    {
        return Config::boolean('haztakki-auth.' . $key);
    }

    public static function nullableString(string $key): ?string
    {
        $value = Config::get('haztakki-auth.' . $key);

        return is_string($value) && $value !== '' ? $value : null;
    }

    /**
     * @return array<array-key, mixed>
     */
    public static function array(string $key): array
    {
        return Config::array('haztakki-auth.' . $key);
    }

    /**
     * @template TClass of object
     *
     * @param  class-string<TClass>  $parent
     * @return class-string<TClass>
     */
    public static function ensureSubclass(mixed $class, string $parent, string $key): string
    {
        if (! is_string($class) || ! is_a($class, $parent, true)) {
            throw new LogicException(sprintf('[haztakki-auth.%s] must be a class that extends or implements [%s].', $key, $parent));
        }

        return $class;
    }
}
