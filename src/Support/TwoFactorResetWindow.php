<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Models\User;
use Illuminate\Support\Facades\Date;

/**
 * @internal
 */
class TwoFactorResetWindow
{
    public static function isPending(User $user): bool
    {
        return $user->hasRequestedTwoFactorReset() && static::lapsesAt($user)->isFuture();
    }

    public static function availableAt(User $user): CarbonInterface
    {
        return ($user->two_factor_reset_requested_at ?? Date::now())
            ->copy()
            ->addHours(AuthConfiguration::integer('two_factor_reset.wait_in_hours'));
    }

    public static function lapsesAt(User $user): CarbonInterface
    {
        return static::availableAt($user)
            ->copy()
            ->addHours(AuthConfiguration::integer('two_factor_reset.completion_window_in_hours'));
    }
}
