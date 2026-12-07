<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\Models\User;
use Illuminate\Support\Facades\Config;

/**
 * @internal
 */
class PasswordFingerprint
{
    public static function of(User $user): string
    {
        return hash_hmac('sha256', (string) $user->getAuthPassword(), Config::string('app.key'));
    }

    public static function matches(User $user, mixed $fingerprint): bool
    {
        return is_string($fingerprint) && hash_equals(static::of($user), $fingerprint);
    }
}
