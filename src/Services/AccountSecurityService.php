<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Events\SessionsSignedOut;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Str;

class AccountSecurityService
{
    public function __construct(
        protected SignOutNoticeService $signOutNoticeService,
        protected DeviceSessionService $deviceSessionService,
    ) {}

    /**
     * Without device sessions, other devices are not signed
     * out here. The application's AuthenticateSession
     * middleware signs them out instead.
     */
    public function passwordChanged(User $user, ?string $currentSessionId, SignOutReason $reason): void
    {
        $this->rotateRememberToken($user);

        if (Feature::DeviceSessions->isEnabled()) {
            $this->signOutOtherDevices($user, $currentSessionId, $reason);
        }

        $user->notify(AuthConfig::notification('password_changed', $reason));
    }

    /**
     * Signs the account out on every device, this one included, so
     * nobody stays signed in after the account is taken back.
     */
    public function signOutEverywhere(User $user, SignOutReason $reason): void
    {
        $this->rotateRememberToken($user);

        if (Feature::DeviceSessions->isEnabled()) {
            $this->signOutOtherDevices($user, null, $reason);
        }
    }

    public function signOutDevice(User $user, string $sqid, string $currentSessionId, ?string $note = null): void
    {
        Feature::DeviceSessions->ensureEnabled();

        $device = $this->otherDevice($user, $sqid, $currentSessionId);

        if ($device instanceof DeviceSession) {
            $this->rotateRememberToken($user);
            $this->signOutSession($device->session_id, SignOutReason::SignedOut, $note);

            SessionsSignedOut::announce($user);
        }
    }

    public function signOutOtherDevices(User $user, ?string $currentSessionId, SignOutReason $reason): void
    {
        $sessionIds = $this->deviceSessionService->otherIds($user, $currentSessionId);

        if ($sessionIds->isNotEmpty()) {
            $this->rotateRememberToken($user);
        }

        foreach ($sessionIds as $sessionId) {
            $this->signOutSession($sessionId, $reason);
        }

        if ($sessionIds->isNotEmpty()) {
            SessionsSignedOut::announce($user);
        }
    }

    protected function sessionGuard(): ?SessionGuard
    {
        $guard = App::make(AuthFactory::class)->guard();

        return $guard instanceof SessionGuard ? $guard : null;
    }

    /**
     * Matches the guard's own "remember" setting, which defaults to 400 days.
     */
    protected function rememberDurationInMinutes(): int
    {
        $duration = Config::get('auth.guards.' . Auth::getDefaultDriver() . '.remember');

        return is_numeric($duration) ? (int) $duration : 576000;
    }

    protected function otherDevice(User $user, string $sqid, string $currentSessionId): ?DeviceSession
    {
        $key = AuthConfig::deviceSessionModel()::keyFromSqid($sqid);

        if ($key === null) {
            return null;
        }

        return $user->deviceSessions()
            ->where('session_id', '!=', $currentSessionId)
            ->find($key);
    }

    protected function signOutSession(string $sessionId, SignOutReason $reason, ?string $note = null): void
    {
        $this->signOutNoticeService->record($sessionId, $reason, $note);
        $this->deviceSessionService->forget($sessionId);
    }

    /**
     * A signed-out device would otherwise sign straight back
     * in with its "remember me" cookie. The remember token
     * is shared by every device, so this browser's cookie
     * is renewed with the new one.
     */
    private function rotateRememberToken(User $user): void
    {
        $user->forceFill([
            'remember_token' => Str::random(60),
        ])
            ->save();

        $this->renewCurrentRememberCookie($user);
    }

    private function renewCurrentRememberCookie(User $user): void
    {
        $guard = $this->sessionGuard();

        if (! $guard instanceof SessionGuard || ! $user->is($guard->user())) {
            return;
        }

        $cookieName = $guard->getRecallerName();

        if (! Request::hasCookie($cookieName) && ! Cookie::hasQueued($cookieName)) {
            return;
        }

        Cookie::queue(Cookie::make(
            $cookieName,
            $user->getAuthIdentifier() . '|' . $user->getRememberToken() . '|' . $guard->hashPasswordForCookie($user->getAuthPassword()),
            $this->rememberDurationInMinutes(),
        ));
    }
}
