<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\ApplicationGuard;
use Haztakki\Auth\Support\CurrentGuard;
use Haztakki\Auth\Support\SignInRequest;
use Illuminate\Auth\Events\CurrentDeviceLogout;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\SessionGuard;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Session;

/**
 * @internal
 */
class AuthenticationEventService
{
    public function __construct(
        protected ApplicationGuard $applicationGuard,
        protected ConfirmationSessionService $confirmationSessionService,
        protected RememberService $rememberService,
        protected SecurityLogService $securityLogService,
        protected InvitationService $invitationService,
        protected DeviceSessionService $deviceSessionService,
        protected SignOutNoticeService $signOutNoticeService,
    ) {}

    public function signedIn(Login $event): void
    {
        $isApplicationGuard = $this->applicationGuard->is($event->guard);

        if ($isApplicationGuard) {
            $this->confirmationSessionService->forget();

            $this->forgetSignedOutDevice();
        }

        $afterRefusedRecall = SignInRequest::startSignIn();

        $guard = Auth::guard($event->guard);

        if ($isApplicationGuard && $event->remember && $event->user instanceof User && $guard instanceof SessionGuard) {
            $this->applyRememberChoice($event->user, $guard, $afterRefusedRecall);
        }

        if (SignInRequest::refusedRecall() || ! $event->user instanceof User) {
            return;
        }

        if ($isApplicationGuard && Feature::SecurityLog->isEnabled()) {
            $this->securityLogService->record($event->user, 'signed_in', array_filter([
                'remembered' => $event->remember,
                'provider' => SignInRequest::provider(),
                'by_remember_cookie' => $guard instanceof SessionGuard && $guard->viaRemember() && ! SignInRequest::isFreshSignIn(),
            ]));
        }

        $this->invitationService->revoke($event->user);
    }

    public function signedOut(Logout|CurrentDeviceLogout $event): void
    {
        if (! $this->applicationGuard->is($event->guard)) {
            return;
        }

        $this->rememberService->forget();

        if (SignInRequest::refusedRecall() || ! $event->user instanceof User) {
            return;
        }

        if (Feature::SecurityLog->isEnabled()) {
            $this->securityLogService->record($event->user, 'signed_out');
        }

        $owner = Feature::DeviceSessions->isEnabled() ? $this->deviceSessionService->ownerFor($event->user) : null;

        if ($owner instanceof User) {
            $this->deviceSessionService->release($owner, Session::getId());
        }
    }

    // Signing in again on a device that was signed out remotely starts
    // afresh, so the old device's notice must not end the new sign-in.
    protected function forgetSignedOutDevice(): void
    {
        if (CurrentGuard::sharesSession() && $this->signOutNoticeService->forDevice(Session::get(CurrentGuard::deviceSessionKey())) !== null) {
            Session::forget(CurrentGuard::deviceSessionKey());
        }
    }

    protected function applyRememberChoice(User $user, SessionGuard $guard, bool $afterRefusedRecall): void
    {
        if (! $guard->viaRemember() || $afterRefusedRecall) {
            $this->rememberService->remember($user, $guard);

            return;
        }

        if (! $this->rememberService->recall($user, $guard, Request::instance())) {
            SignInRequest::refuseRecall();

            $this->rememberService->forget();

            Cookie::queue(Cookie::forget($guard->getRecallerName()));

            $guard->logoutCurrentDevice();
        }
    }
}
