<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Session;

/**
 * @internal
 */
class CurrentGuard
{
    public static function name(): string
    {
        return Auth::getDefaultDriver();
    }

    public static function signOutThisDevice(): void
    {
        Auth::logoutCurrentDevice();
        Session::invalidate();
        Session::regenerateToken();
    }

    public static function session(): ?SessionGuard
    {
        $guard = App::make(AuthFactory::class)->guard();

        return $guard instanceof SessionGuard ? $guard : null;
    }
}
