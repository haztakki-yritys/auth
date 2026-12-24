<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfiguration;
use LogicException;
use SensitiveParameter;

// The prefix and a CRC32 checksum let a secret scanner find a secret and confirm it offline. Its 43
// base62 characters hold 256 random bits, and nothing in a secret names the user or the device.
/**
 * @internal
 */
class TokenString
{
    public static function generate(?string $kind = null): string
    {
        $secret = '';

        for ($position = 0; $position < static::secretLength(); $position++) {
            $secret .= static::alphabet()[random_int(0, strlen(static::alphabet()) - 1)];
        }

        return static::prefix($kind).$secret.static::checksum($secret);
    }

    public static function isWellFormed(#[SensitiveParameter] mixed $value, ?string $kind = null): bool
    {
        if (! is_string($value)) {
            return false;
        }

        $prefix = static::prefix($kind);

        $length = strlen($prefix) + static::secretLength() + static::checksumLength();

        if (strlen($value) !== $length || ! str_starts_with($value, $prefix)) {
            return false;
        }

        $secret = substr($value, strlen($prefix), static::secretLength());

        $checksum = substr($value, -static::checksumLength());

        return strspn($secret, static::alphabet()) === static::secretLength()
            && hash_equals(static::checksum($secret), $checksum);
    }

    protected static function alphabet(): string
    {
        return '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
    }

    protected static function secretLength(): int
    {
        return 43;
    }

    protected static function checksumLength(): int
    {
        return 6;
    }

    protected static function prefix(?string $kind): string
    {
        $prefix = AuthConfiguration::string('tokens.prefix');

        if (preg_match('/^[a-z][a-z0-9]{1,9}$/', $prefix) !== 1) {
            throw new LogicException('[haztakki-auth.tokens.prefix] must be 2 to 10 lowercase letters and digits, starting with a letter.');
        }

        return $prefix.($kind === null ? '' : $kind).'_';
    }

    protected static function checksum(#[SensitiveParameter] string $secret): string
    {
        $value = crc32($secret);

        $encoded = '';

        $base = strlen(static::alphabet());

        for ($position = 0; $position < static::checksumLength(); $position++) {
            $encoded = static::alphabet()[$value % $base].$encoded;

            $value = intdiv($value, $base);
        }

        return $encoded;
    }
}
