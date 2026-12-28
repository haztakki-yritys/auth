<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Illuminate\Support\Facades\Lang;
use Illuminate\Validation\ValidationException;

/**
 * @internal
 */
class Errors
{
    public static function codeIncorrect(): ValidationException
    {
        return static::on('code', 'haztakki-auth::one_time_codes.incorrect');
    }

    public static function codeIncorrectOrExpired(): ValidationException
    {
        return static::on('code', 'haztakki-auth::one_time_codes.incorrect_or_expired');
    }

    public static function phoneInUse(string $field): ValidationException
    {
        return static::on($field, 'haztakki-auth::profile.phone_taken');
    }

    /**
     * @param  array<string, string|int>  $replace
     */
    public static function on(string $field, string $key, array $replace = []): ValidationException
    {
        return ValidationException::withMessages([
            $field => Lang::get($key, $replace),
        ]);
    }

    public static function accountChanged(string $field): ValidationException
    {
        return static::on($field, 'haztakki-auth::profile.account_changed');
    }

    public static function emailInUse(): ValidationException
    {
        return static::on('email', 'haztakki-auth::profile.email_taken');
    }
}
