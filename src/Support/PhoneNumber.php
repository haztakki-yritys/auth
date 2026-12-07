<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;

/**
 * @internal
 */
class PhoneNumber
{
    public static function isValid(mixed $phone): bool
    {
        return is_string($phone) && preg_match(AuthConfig::string('phone.pattern'), $phone) === 1;
    }

    public static function ensureValid(string $phone): void
    {
        if (! static::isValid($phone)) {
            throw Errors::on('phone', 'Enter a phone number in international format, such as +358401234567.');
        }
    }

    public static function belongsToAnotherUser(string $phone, ?User $user = null): bool
    {
        return AuthConfig::userModel()::query()
            ->where('phone', $phone)
            ->when($user !== null, fn ($query) => $query->whereKeyNot($user?->getKey()))
            ->exists();
    }

    public static function masked(string $phone): string
    {
        return '•••• ' . static::lastDigits($phone);
    }

    protected static function lastDigits(string $phone): string
    {
        return substr((string) preg_replace('/\D/', '', $phone), -4);
    }
}
