<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Events\DevicesSignedOutRemotely;
use Haztakki\Auth\Events\SignOutBroadcast;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\CurrentGuard;
use Haztakki\Auth\Support\UserCookie;
use Illuminate\Auth\SessionGuard;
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
        protected AccountDeletionService $accountDeletionService,
        protected TrustedDeviceService $trustedDeviceService,
        protected ImpersonationService $impersonationService,
        protected RememberService $rememberService,
        protected InvitationService $invitationService,
    ) {}

    /**
     * @internal
     */
    public function passwordChanged(User $user, ?DeviceSession $current, SignOutReason $reason): void
    {
        $this->twoFactorService->forgetResetRequest($user);

        $this->twoFactorService->forgetUnconfirmed($user);

        $this->endOtherSessions($user, $current, $reason);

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

    public function signOutDevice(User $user, DeviceSession|string $device, ?DeviceSession $current = null, ?string $note = null): bool
    {
        Feature::DeviceSessions->ensureEnabled();

        $device = $this->deviceSessionService->otherDevice($user, $device instanceof DeviceSession ? $device->identifier() : $device, $current ?? CurrentDevice::for($user));

        if (! $device instanceof DeviceSession) {
            return false;
        }

        $this->endOtherDeviceTokens($user);

        $this->signOutDeviceRow($device, SignOutReason::SignedOut, $note);

        $this->announceSignedOut($user, [$device->identifier()], SignOutReason::SignedOut);

        return true;
    }

    /**
     * @internal
     */
    public function signOutOtherDevices(User $user, ?DeviceSession $current, SignOutReason $reason): void
    {
        $devices = $this->deviceSessionService->others($user, $current);

        $this->endOtherDeviceTokens($user);

        if ($devices->isEmpty()) {
            return;
        }

        foreach ($devices as $device) {
            $this->signOutDeviceRow($device, $reason);
        }

        // An application that signed itself out along with the rest keeps no trust either.
        $token = CurrentDevice::token();

        if ($token !== null && $devices->contains($token)) {
            $this->trustedDeviceService->dropRenewedTrustKey();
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
            $removed = [...$removed, ...$this->removeAddedTwoFactor($user, $keepTwoFactorConfirmedBefore)];
        }

        if ($user->passkeys()->delete() > 0) {
            $removed[] = 'passkeys';
        }

        if ($user->socialAccounts()->delete() > 0) {
            $removed[] = 'social_accounts';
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
            'password' => $this->unusablePassword(),
        ])
            ->save();

        $this->invitationService->revoke($user);

        $removed = $this->removeAddedSignInMethods($user, $keepTwoFactorConfirmedBefore);

        $this->accountDeletionService->cancelEvenWhenOff($user);

        return $removed;
    }

    /**
     * @return list<string>
     */
    protected function removeAddedTwoFactor(User $user, ?CarbonInterface $keepTwoFactorConfirmedBefore): array
    {
        $keep = $keepTwoFactorConfirmedBefore instanceof CarbonInterface
            && $user->hasConfirmedTwoFactor()
            && $user->two_factor_confirmed_at?->lessThan($keepTwoFactorConfirmedBefore);

        if ($keep) {
            $this->twoFactorService->replaceRecoveryCodes($user);

            return ['recovery_codes'];
        }

        $removed = $user->hasConfirmedTwoFactor() ? ['two_factor'] : [];

        $this->twoFactorService->remove($user);

        return $removed;
    }

    // A random password that nobody knows keeps everyone out until the owner resets it.
    protected function unusablePassword(): string
    {
        return Str::random(64);
    }

    // Laravel's own length for a remember token.
    protected function rememberTokenLength(): int
    {
        return 60;
    }

    protected function rememberDurationInMinutes(): int
    {
        $duration = Config::get('auth.guards.'.CurrentGuard::name().'.remember');

        return is_numeric($duration) ? (int) $duration : UserCookie::browserCookieLimitInMinutes();
    }

    protected function endOtherSessions(User $user, ?DeviceSession $current, SignOutReason $reason): void
    {
        if (Feature::DeviceSessions->isEnabled()) {
            $this->signOutOtherDevices($user, $current, $reason);
        } else {
            // Device sessions are off, but tokens issued while they were on must not come back when they're switched on again.
            AuthConfig::deviceSessionModel()::query()
                ->belongingTo($user)
                ->whereNotNull('token_hash')
                ->delete();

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

    protected function signOutDeviceRow(DeviceSession $device, SignOutReason $reason, ?string $note = null): void
    {
        if ($device->isToken()) {
            $this->signOutNoticeService->recordForToken((string) $device->token_hash, $reason, $note, $device->dpop_jkt);

            $this->deviceSessionService->revoke($device, DeviceSessionEndReason::SignedOutRemotely);

            return;
        }

        $this->signOutNoticeService->record((string) $device->session_id, $reason, $note);

        if (CurrentGuard::sharesSession()) {
            $this->signOutNoticeService->recordForDevice($device, $reason, $note);
        }

        $this->deviceSessionService->forget((string) $device->session_id);

        $this->endMovedSession($device, $reason, $note);
    }

    // A player signing in gives the shared session, and its row, a new ID, so a
    // row can move while it's being signed out and leave a session behind it.
    protected function endMovedSession(DeviceSession $device, SignOutReason $reason, ?string $note): void
    {
        if (! CurrentGuard::sharesSession()) {
            return;
        }

        $movedSessionId = $device->newQuery()
            ->useWritePdo()
            ->whereKey($device->getKey())
            ->whereNot('session_id', $device->session_id)
            ->value('session_id');

        if (! is_string($movedSessionId)) {
            return;
        }

        $this->signOutNoticeService->record($movedSessionId, $reason, $note);

        $this->deviceSessionService->forget($movedSessionId);
    }

    protected function endOtherDeviceTokens(User $user): void
    {
        $this->trustedDeviceService->forgetOtherDevices($user);

        $user->forceFill([
            'remember_token' => Str::random($this->rememberTokenLength()),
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
