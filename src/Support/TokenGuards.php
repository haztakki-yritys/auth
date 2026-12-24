<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\Guards\TokenGuard;
use Illuminate\Support\Facades\Config;

/**
 * @internal
 */
class TokenGuards
{
    /**
     * @return list<string>
     */
    public static function names(): array
    {
        $names = [];

        foreach (Config::array('auth.guards', []) as $name => $guard) {
            if (is_string($name) && is_array($guard) && ($guard['driver'] ?? null) === TokenGuard::driver()) {
                $names[] = $name;
            }
        }

        return $names;
    }

    /**
     * @param  list<string>  $guards
     */
    public static function onlyTokens(array $guards): bool
    {
        return $guards !== [] && array_diff($guards, static::names()) === [];
    }
}
