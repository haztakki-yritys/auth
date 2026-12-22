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
        return static::on('code', 'That code is incorrect.');
    }

    public static function codeIncorrectOrExpired(): ValidationException
    {
        return static::on('code', 'That code is incorrect or has expired.');
    }

    public static function phoneInUse(string $field): ValidationException
    {
        return static::on($field, 'That phone number is already in use.');
    }

    /**
     * @param  array<string, string|int>  $replace
     */
    public static function on(string $field, string $message, array $replace = []): ValidationException
    {
        return ValidationException::withMessages([
            $field => Lang::get($message, $replace),
        ]);
    }

    public static function emailInUse(): ValidationException
    {
        return static::on('email', 'That email address already has an account.');
    }
}
