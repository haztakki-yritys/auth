<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;
use Illuminate\Database\Eloquent\Builder;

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
            throw Errors::on('phone', 'haztakki-auth::profile.phone_format');
        }
    }

    public static function belongsToAnotherUser(string $phone, ?User $user = null): bool
    {
        return AuthConfig::userModel()::query()
            ->withPhone($phone)
            ->when($user !== null, fn (Builder $query): Builder => $query->whereKeyNot($user?->getKey()))
            ->exists();
    }

    public static function masked(string $phone): string
    {
        return '•••• '.static::lastDigits($phone);
    }

    protected static function lastDigits(string $phone): string
    {
        return substr((string) preg_replace('/\D/', '', $phone), -4);
    }
}
