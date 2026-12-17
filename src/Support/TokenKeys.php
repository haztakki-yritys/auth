<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Exceptions\TokenKeyException;
use Illuminate\Support\Facades\Config;
use SensitiveParameter;

/**
 * The secret application tokens, sign-in challenges, device keys, and trust keys are hashed with.
 *
 * The master key is never used directly. Each use gets its own key, derived with HKDF.
 *
 * @internal
 */
class TokenKeys
{
    public const string TOKENS = 'haztakki-auth/tokens/v1';

    public const string CHALLENGES = 'haztakki-auth/challenges/v1';

    public const string DEVICE_KEYS = 'haztakki-auth/device-keys/v1';

    public const string TRUST_KEYS = 'haztakki-auth/trust-keys/v1';

    public const string DPOP_NONCES = 'haztakki-auth/dpop-nonces/v1';

    protected const string KEY_ID = 'haztakki-auth/key-id/v1';

    protected const int KEY_BYTES = 32;

    public static function generate(): string
    {
        return 'base64:'.base64_encode(random_bytes(32));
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

    /**
     * Checks both settings, so a mistake in either fails closed.
     */
    public static function current(): string
    {
        $key = static::decode(AuthConfig::value('tokens.key'), 'tokens.key')
            ?? throw TokenKeyException::missing();

        if (static::isAppKey($key)) {
            throw TokenKeyException::sameAsAppKey();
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
        $configured = AuthConfig::value('tokens.previous_keys');

        $keys = is_array($configured) ? $configured : explode(',', is_string($configured) ? $configured : '');

        $previous = [];

        foreach ($keys as $key) {
            if (! is_string($key) || trim($key) === '') {
                continue;
            }

            $decoded = static::decode(trim($key), 'tokens.previous_keys')
                ?? throw TokenKeyException::invalid('tokens.previous_keys');

            if (static::isAppKey($decoded)) {
                throw TokenKeyException::sameAsAppKey();
            }

            $previous[] = $decoded;
        }

        return $previous;
    }

    /**
     * The current key first, then each previous key.
     *
     * @return list<string>
     */
    public static function all(): array
    {
        return [static::current(), ...static::previous()];
    }

    public static function derive(#[SensitiveParameter] string $key, string $use): string
    {
        return hash_hkdf('sha256', $key, 32, $use);
    }

    public static function hash(#[SensitiveParameter] string $value, string $use, #[SensitiveParameter] ?string $key = null): string
    {
        return hash_hmac('sha256', $value, static::derive($key ?? static::current(), $use));
    }

    /**
     * A short name for a key, which says nothing about the key itself.
     */
    public static function id(#[SensitiveParameter] ?string $key = null): string
    {
        return substr(hash_hmac('sha256', 'key-id', static::derive($key ?? static::current(), static::KEY_ID)), 0, 16);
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

        if ($decoded === false || strlen($decoded) !== static::KEY_BYTES) {
            throw TokenKeyException::invalid($setting);
        }

        return $decoded;
    }

    protected static function isAppKey(#[SensitiveParameter] string $key): bool
    {
        $appKey = Config::get('app.key');

        if (! is_string($appKey) || $appKey === '') {
            return false;
        }

        $decoded = str_starts_with($appKey, 'base64:') ? base64_decode(substr($appKey, 7), true) : $appKey;

        return hash_equals($appKey, $key) || (is_string($decoded) && hash_equals($decoded, $key));
    }
}
