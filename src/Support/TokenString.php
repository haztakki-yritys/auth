<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfig;
use LogicException;
use SensitiveParameter;

/**
 * Makes and recognises the secrets the package hands to applications: tokens, challenges, and device keys.
 *
 * Each is the prefix, an underscore, 43 base62 characters drawn from
 * the system's secure random source (256 bits), and a 6 character
 * CRC32 checksum, so a secret scanner can spot one and confirm
 * it offline. Nothing in it names the user or the device.
 *
 * @internal
 */
class TokenString
{
    protected const string ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

    protected const int SECRET_LENGTH = 43;

    protected const int CHECKSUM_LENGTH = 6;

    public static function generate(?string $kind = null): string
    {
        $secret = '';

        for ($i = 0; $i < static::SECRET_LENGTH; $i++) {
            $secret .= static::ALPHABET[random_int(0, 61)];
        }

        return static::prefix($kind).$secret.static::checksum($secret);
    }

    /**
     * Whether the value has the shape of one of these secrets and its checksum matches.
     */
    public static function isWellFormed(#[SensitiveParameter] mixed $value, ?string $kind = null): bool
    {
        if (! is_string($value)) {
            return false;
        }

        $prefix = static::prefix($kind);
        $length = strlen($prefix) + static::SECRET_LENGTH + static::CHECKSUM_LENGTH;

        if (strlen($value) !== $length || ! str_starts_with($value, $prefix)) {
            return false;
        }

        $secret = substr($value, strlen($prefix), static::SECRET_LENGTH);
        $checksum = substr($value, -static::CHECKSUM_LENGTH);

        return strspn($secret, static::ALPHABET) === static::SECRET_LENGTH
            && hash_equals(static::checksum($secret), $checksum);
    }

    protected static function prefix(?string $kind): string
    {
        $prefix = AuthConfig::string('tokens.prefix');

        if (preg_match('/^[a-z][a-z0-9]{1,9}$/', $prefix) !== 1) {
            throw new LogicException('[haztakki-auth.tokens.prefix] must be 2 to 10 lowercase letters and digits, starting with a letter.');
        }

        return $prefix.($kind === null ? '' : $kind).'_';
    }

    protected static function checksum(#[SensitiveParameter] string $secret): string
    {
        $value = crc32($secret);
        $encoded = '';

        for ($i = 0; $i < static::CHECKSUM_LENGTH; $i++) {
            $encoded = static::ALPHABET[$value % 62].$encoded;
            $value = intdiv($value, 62);
        }

        return $encoded;
    }
}
