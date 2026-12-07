<?php

declare(strict_types=1);

namespace Haztakki\Auth\Listeners;

use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\ConfirmationSession;
use Haztakki\Auth\Services\InvitationService;
use Haztakki\Auth\Services\RememberService;
use Haztakki\Auth\Services\SecurityLogService;
use Haztakki\Auth\Support\AppGuard;
use Haztakki\Auth\Support\SignInRequest;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\SessionGuard;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Request;

/**
 * @internal
 */
class HandleSignIn
{
    public function __construct(
        protected AppGuard $appGuard,
        protected ConfirmationSession $confirmationSession,
        protected RememberService $rememberService,
        protected SecurityLogService $securityLogService,
        protected InvitationService $invitationService,
    ) {}

    public function handle(Login $event): void
    {
        $isAppGuard = $this->appGuard->is($event->guard);

        if ($isAppGuard) {
            $this->confirmationSession->forget();
        }

        $afterRefusedRecall = SignInRequest::startSignIn();
        $guard = Auth::guard($event->guard);

        if ($isAppGuard && $event->remember && $event->user instanceof User && $guard instanceof SessionGuard) {
            $this->applyRememberChoice($event->user, $guard, $afterRefusedRecall);
        }

        if (SignInRequest::refusedRecall() || ! $event->user instanceof User) {
            return;
        }

        if ($isAppGuard && Feature::SecurityLog->isEnabled()) {
            $this->securityLogService->record($event->user, 'signed_in', array_filter([
                'remembered' => $event->remember,
                'by_remember_cookie' => $guard instanceof SessionGuard && $guard->viaRemember() && ! SignInRequest::isFreshSignIn(),
            ]));
        }

        $this->invitationService->revoke($event->user);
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
