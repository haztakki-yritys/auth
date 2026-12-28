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

    // Whether the account still has the password it had when this copy of it was loaded, as securing an
    // account replaces it. The row stays locked until the caller's transaction ends, so whatever
    // secures the account next waits, and then undoes what the caller saved.
    public static function isUnchanged(User $user): bool
    {
        $current = $user->newQuery()
            ->whereKey($user->getKey())
            ->lockForUpdate()
            ->first();

        return $current instanceof User && static::matches($current, static::of($user));
    }
}
