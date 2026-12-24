<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\TokenKeyUse;
use Haztakki\Auth\Exceptions\TokenKeyException;
use Illuminate\Support\Facades\Config;
use SensitiveParameter;

// The master key is never used directly. Each use gets its own key, derived with HKDF.
/**
 * @internal
 */
class TokenKeys
{
    public static function generate(): string
    {
        return 'base64:'.base64_encode(random_bytes(static::keyBytes()));
    }

    public static function isConfigured(): bool
    {
        try {
            static::current();

            return true;
        } catch (TokenKeyException) {
            return false;
        }
    }

    // Checks both settings, so a mistake in either fails closed.
    public static function current(): string
    {
        $key = static::decode(AuthConfiguration::value('tokens.key'), 'tokens.key')
            ?? throw TokenKeyException::missing();

        if (static::isApplicationKey($key)) {
            throw TokenKeyException::sameAsApplicationKey();
        }

        foreach (static::previous() as $previous) {
            if (hash_equals($previous, $key)) {
                throw TokenKeyException::reused();
            }
        }

        return $key;
    }

    /**
     * @return list<string>
     */
    public static function previous(): array
    {
        $configured = AuthConfiguration::value('tokens.previous_keys');

        $keys = is_array($configured) ? $configured : explode(',', is_string($configured) ? $configured : '');

        $previous = [];

        foreach ($keys as $key) {
            if (! is_string($key) || trim($key) === '') {
                continue;
            }

            $decoded = static::decode(trim($key), 'tokens.previous_keys')
                ?? throw TokenKeyException::invalid('tokens.previous_keys');

            if (static::isApplicationKey($decoded)) {
                throw TokenKeyException::sameAsApplicationKey();
            }

            $previous[] = $decoded;
        }

        return $previous;
    }

    /**
     * @return list<string>
     */
    public static function all(): array
    {
        return [static::current(), ...static::previous()];
    }

    public static function derive(#[SensitiveParameter] string $key, TokenKeyUse $use): string
    {
        return hash_hkdf('sha256', $key, static::keyBytes(), $use->value);
    }

    public static function hash(#[SensitiveParameter] string $value, TokenKeyUse $use, #[SensitiveParameter] ?string $key = null): string
    {
        return hash_hmac('sha256', $value, static::derive($key ?? static::current(), $use));
    }

    // A short name that says nothing about the key itself.
    public static function id(#[SensitiveParameter] ?string $key = null): string
    {
        return substr(hash_hmac('sha256', 'key-id', static::derive($key ?? static::current(), TokenKeyUse::KeyId)), 0, 16);
    }

    protected static function decode(mixed $value, string $setting): ?string
    {
        $value = Strings::filled(is_string($value) ? trim($value) : null);

        if ($value === null) {
            return null;
        }

        if (! str_starts_with($value, 'base64:')) {
            throw TokenKeyException::invalid($setting);
        }

        $decoded = base64_decode(substr($value, 7), true);

        if ($decoded === false || strlen($decoded) !== static::keyBytes()) {
            throw TokenKeyException::invalid($setting);
        }

        return $decoded;
    }

    protected static function isApplicationKey(#[SensitiveParameter] string $key): bool
    {
        $applicationKey = Config::get('app.key');

        if (! is_string($applicationKey) || $applicationKey === '') {
            return false;
        }

        $decoded = str_starts_with($applicationKey, 'base64:') ? base64_decode(substr($applicationKey, 7), true) : $applicationKey;

        return hash_equals($applicationKey, $key) || (is_string($decoded) && hash_equals($decoded, $key));
    }

    /**
     * @return positive-int
     */
    protected static function keyBytes(): int
    {
        return 32;
    }
}
