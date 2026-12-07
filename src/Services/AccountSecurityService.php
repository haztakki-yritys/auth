<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Events\DevicesSignedOutRemotely;
use Haztakki\Auth\Events\SignOutBroadcast;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentGuard;
use Haztakki\Auth\Support\UserCookie;
use Illuminate\Auth\SessionGuard;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Str;

class AccountSecurityService
{
    public function __construct(
        protected SignOutNoticeService $signOutNoticeService,
        protected DeviceSessionService $deviceSessionService,
        protected TwoFactorService $twoFactorService,
        protected AccountDeletionService $accountDeletionService,
        protected TrustedDeviceService $trustedDeviceService,
        protected ImpersonationService $impersonationService,
        protected RememberService $rememberService,
        protected InvitationService $invitationService,
    ) {}

    /**
     * @internal
     */
    public function passwordChanged(User $user, ?string $currentSessionId, SignOutReason $reason): void
    {
        $this->twoFactorService->forgetResetRequest($user);
        $this->twoFactorService->forgetUnconfirmed($user);

        $this->endOtherSessions($user, $currentSessionId, $reason);

        $user->notify(AuthConfig::notification('password_changed', $reason));
    }

    /**
     * @return list<string>
     */
    public function secureAccount(User $user, SignOutReason $reason = SignOutReason::SignedOut): array
    {
        return $this->lockDown($user, $reason, null);
    }

    /**
     * @internal
     *
     * @return list<string>
     */
    public function secureReclaimedAccount(User $user, CarbonInterface $keepTwoFactorConfirmedBefore): array
    {
        return $this->lockDown($user, SignOutReason::AccountReclaimed, $keepTwoFactorConfirmedBefore);
    }

    public function signOutEverywhere(User $user, SignOutReason $reason = SignOutReason::SignedOut): void
    {
        $this->endOtherSessions($user, null, $reason);
    }

    public function signOutDevice(User $user, DeviceSession|string $device, ?string $currentSessionId = null, ?string $note = null): bool
    {
        Feature::DeviceSessions->ensureEnabled();

        $device = $this->deviceSessionService->otherDevice($user, $device instanceof DeviceSession ? $device->identifier() : $device, $currentSessionId ?? Session::getId());

        if (! $device instanceof DeviceSession) {
            return false;
        }

        $this->endOtherDeviceTokens($user);
        $this->signOutSession($device->session_id, SignOutReason::SignedOut, $note);

        $this->announceSignedOut($user, [$device->identifier()], SignOutReason::SignedOut);

        return true;
    }

    /**
     * @internal
     */
    public function signOutOtherDevices(User $user, ?string $currentSessionId, SignOutReason $reason): void
    {
        $devices = $this->deviceSessionService->others($user, $currentSessionId);

        $this->endOtherDeviceTokens($user);

        if ($devices->isEmpty()) {
            return;
        }

        foreach ($devices as $device) {
            $this->signOutSession($device->session_id, $reason);
        }

        $identifiers = array_values($devices->map(fn (DeviceSession $device): string => $device->identifier())->all());

        $this->announceSignedOut($user, $identifiers, $reason);
    }

    /**
     * @internal
     *
     * @return list<string>
     */
    public function removeAddedSignInMethods(User $user, ?CarbonInterface $keepTwoFactorConfirmedBefore = null): array
    {
        $removed = $user->hasPhone() ? ['phone'] : [];

        $user->fillWithoutPhone()
            ->forceFill([
                'pending_email' => null,
            ])
            ->save();

        if ($user->hasTwoFactorData()) {
            $keep = $keepTwoFactorConfirmedBefore instanceof CarbonInterface
                && $user->hasConfirmedTwoFactor()
                && $user->two_factor_confirmed_at?->lessThan($keepTwoFactorConfirmedBefore);

            if ($keep) {
                $removed[] = 'recovery_codes';
                $this->twoFactorService->replaceRecoveryCodes($user);
            } else {
                if ($user->hasConfirmedTwoFactor()) {
                    $removed[] = 'two_factor';
                }

                $this->twoFactorService->remove($user);
            }
        }

        if ($user->passkeys()->delete() > 0) {
            $removed[] = 'passkeys';
        }

        $this->trustedDeviceService->forgetAllDevices($user);
        $user->recognisedDevices()->delete();

        return $removed;
    }

    /**
     * @return list<string>
     */
    protected function lockDown(User $user, SignOutReason $reason, ?CarbonInterface $keepTwoFactorConfirmedBefore): array
    {
        $this->endOtherSessions($user, null, $reason);

        $user->forceFill([
            'password' => Str::random(64),
        ])
            ->save();

        $this->invitationService->revoke($user);

        $removed = $this->removeAddedSignInMethods($user, $keepTwoFactorConfirmedBefore);

        $this->accountDeletionService->cancelEvenWhenOff($user);

        return $removed;
    }

    protected function rememberDurationInMinutes(): int
    {
        $duration = Config::get('auth.guards.' . CurrentGuard::name() . '.remember');

        return is_numeric($duration) ? (int) $duration : UserCookie::BROWSER_COOKIE_LIMIT_IN_MINUTES;
    }

    protected function endOtherSessions(User $user, ?string $currentSessionId, SignOutReason $reason): void
    {
        if (Feature::DeviceSessions->isEnabled()) {
            $this->signOutOtherDevices($user, $currentSessionId, $reason);
        } else {
            $this->endOtherDeviceTokens($user);
        }
    }

    /**
     * @param  list<string>  $identifiers
     */
    protected function announceSignedOut(User $user, array $identifiers, SignOutReason $reason): void
    {
        SignOutBroadcast::announce($user, $identifiers);
        DevicesSignedOutRemotely::dispatch($user, $identifiers, $reason);
    }

    protected function signOutSession(string $sessionId, SignOutReason $reason, ?string $note = null): void
    {
        $this->signOutNoticeService->record($sessionId, $reason, $note);
        $this->deviceSessionService->forget($sessionId);
    }

    protected function endOtherDeviceTokens(User $user): void
    {
        $this->trustedDeviceService->forgetOtherDevices($user);

        $user->forceFill([
            'remember_token' => Str::random(60),
        ])
            ->save();

        $this->renewCurrentRememberCookie($user);
    }

    protected function renewCurrentRememberCookie(User $user): void
    {
        $guard = CurrentGuard::session();

        if (! $guard instanceof SessionGuard || ! $user->is($guard->user()) || $this->impersonationService->isImpersonating()) {
            return;
        }

        $cookieName = $guard->getRecallerName();

        if (! Request::hasCookie($cookieName) && ! Cookie::hasQueued($cookieName)) {
            return;
        }

        $this->rememberService->queueRecallerCookie(
            $user,
            $guard,
            $this->rememberService->remainingMinutes() ?? $this->rememberDurationInMinutes(),
        );
    }
}
