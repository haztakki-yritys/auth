<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Illuminate\Http\Request as HttpRequest;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Session;

/**
 * @internal
 */
class CurrentDevice
{
    public static function useToken(DeviceSession $device, ?HttpRequest $request = null): void
    {
        ($request ?? Request::instance())->attributes->set(static::tokenDeviceAttribute(), $device);
    }

    public static function forgetToken(?HttpRequest $request = null): void
    {
        ($request ?? Request::instance())->attributes->remove(static::tokenDeviceAttribute());
    }

    public static function token(?HttpRequest $request = null): ?DeviceSession
    {
        $device = ($request ?? Request::instance())->attributes->get(static::tokenDeviceAttribute());

        return $device instanceof DeviceSession ? $device : null;
    }

    // A browser's request that also carries a token stays the browser's,
    // unless its route authenticates through a token guard instead.
    public static function isToken(?HttpRequest $request = null): bool
    {
        $request ??= Request::instance();

        if (! static::token($request) instanceof DeviceSession) {
            return false;
        }

        $hasSession = $request->hasSession() && $request->session()->isStarted();

        return ! $hasSession || in_array(Auth::getDefaultDriver(), TokenGuards::names(), true);
    }

    public static function sessionId(): ?string
    {
        if (static::isToken()) {
            return null;
        }

        return Strings::filled(Session::getId());
    }

    public static function for(User $user): ?DeviceSession
    {
        $token = static::token();

        if ($token instanceof DeviceSession && $token->isFor($user)) {
            return $token;
        }

        // A token for someone else may ride along on a browser's request, which is still that browser's device.
        $sessionId = $token instanceof DeviceSession ? static::startedSessionId() : static::sessionId();

        if ($sessionId === null || ! Feature::DeviceSessions->isEnabled()) {
            return null;
        }

        return AuthConfiguration::deviceSessionModel()::query()
            ->belongingTo($user)
            ->withSessionId($sessionId)
            ->first();
    }

    protected static function tokenDeviceAttribute(): string
    {
        return 'haztakki-auth.token-device';
    }

    protected static function startedSessionId(): ?string
    {
        $request = Request::instance();

        return $request->hasSession() && $request->session()->isStarted() ? Strings::filled($request->session()->getId()) : null;
    }
}
