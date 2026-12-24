<?php

declare(strict_types=1);

namespace Haztakki\Auth\Exceptions;

use RuntimeException;

class TokenKeyException extends RuntimeException
{
    public static function missing(): self
    {
        return new self('Application tokens need [HAZTAKKI_AUTH_TOKEN_KEY]. Run "php artisan haztakki:auth:token-key" to make one, and keep it with your other secrets.');
    }

    public static function invalid(string $setting): self
    {
        return new self(sprintf('[haztakki-auth.%s] must be "base64:" followed by exactly 32 random bytes. Run "php artisan haztakki:auth:token-key" to make one.', $setting));
    }

    public static function sameAsApplicationKey(): self
    {
        return new self('[HAZTAKKI_AUTH_TOKEN_KEY] must not be the APP_KEY. Run "php artisan haztakki:auth:token-key" to make a key of its own.');
    }

    public static function reused(): self
    {
        return new self('[HAZTAKKI_AUTH_TOKEN_KEY] is also listed in [HAZTAKKI_AUTH_PREVIOUS_TOKEN_KEYS]. A key is either current or previous.');
    }
}
