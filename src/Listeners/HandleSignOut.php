<?php

declare(strict_types=1);

namespace Haztakki\Auth\Listeners;

use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\RememberService;
use Haztakki\Auth\Services\SecurityLogService;
use Haztakki\Auth\Support\AppGuard;
use Haztakki\Auth\Support\SignInRequest;
use Illuminate\Auth\Events\CurrentDeviceLogout;
use Illuminate\Auth\Events\Logout;
use Illuminate\Support\Facades\Session;

/**
 * @internal
 */
class HandleSignOut
{
    public function __construct(
        protected AppGuard $appGuard,
        protected RememberService $rememberService,
        protected SecurityLogService $securityLogService,
        protected DeviceSessionService $deviceSessionService,
    ) {}

    public function handle(Logout|CurrentDeviceLogout $event): void
    {
        if (! $this->appGuard->is($event->guard)) {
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
}
