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
        protected TwoFactorService $twoFactorService,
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
     * Takes the account back after someone else got into it. The password
     * is replaced, so they can't sign back in with it and the app's
     * AuthenticateSession middleware ends their sessions. Their
     * phone number, two-factor and passkeys are removed too.
     */
    public function secureAccount(User $user, SignOutReason $reason): void
    {
        $user->forceFill([
            'password' => Str::random(64),
            'phone' => null,
            'pending_phone' => null,
            'phone_verified_at' => null,
            'pending_phone_removal' => false,
        ])
            ->save();

        $this->twoFactorService->remove($user);
        $this->removePasskeys($user);
        $this->signOutEverywhere($user, $reason);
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

    public function signOutDevice(User $user, string $identifier, string $currentSessionId, ?string $note = null): void
    {
        Feature::DeviceSessions->ensureEnabled();

        $device = $this->otherDevice($user, $identifier, $currentSessionId);

        if ($device instanceof DeviceSession) {
            $this->rotateRememberToken($user);
            $this->signOutSession($device->session_id, SignOutReason::SignedOut, $note);

            SessionsSignedOut::announce($user, [
                $device->identifier(),
            ]);
        }
    }

    public function signOutOtherDevices(User $user, ?string $currentSessionId, SignOutReason $reason): void
    {
        $devices = $this->deviceSessionService->others($user, $currentSessionId);

        if ($devices->isEmpty()) {
            return;
        }

        $this->rotateRememberToken($user);

        foreach ($devices as $device) {
            $this->signOutSession($device->session_id, $reason);
        }

        SessionsSignedOut::announce($user, array_values($devices->map(fn (DeviceSession $device): string => $device->identifier())->all()));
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

    protected function otherDevice(User $user, string $identifier, string $currentSessionId): ?DeviceSession
    {
        return $user->deviceSessions()
            ->where('session_id', '!=', $currentSessionId)
            ->whereIdentifier($identifier)
            ->first();
    }

    protected function removePasskeys(User $user): void
    {
        if (Feature::Passkeys->isEnabled()) {
            $user->passkeys()->delete();
        }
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
