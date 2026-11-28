<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

class PhoneNumber
{
    /**
     * The last four digits, so an email can name a number
     * without showing all of it to whoever reads it.
     */
    public static function lastDigits(string $phone): string
    {
        return substr((string) preg_replace('/\D/', '', $phone), -4);
    }

    public static function masked(string $phone): string
    {
        return '•••• ' . static::lastDigits($phone);
    }
}
