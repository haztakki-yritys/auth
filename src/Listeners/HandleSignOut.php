<?php

declare(strict_types=1);

namespace Haztakki\Auth\Listeners;

use Haztakki\Auth\Services\AuthenticationEventService;
use Illuminate\Auth\Events\CurrentDeviceLogout;
use Illuminate\Auth\Events\Logout;

/**
 * @internal
 */
class HandleSignOut
{
    public function __construct(protected AuthenticationEventService $authenticationEventService) {}

    public function handle(Logout|CurrentDeviceLogout $event): void
    {
        $this->authenticationEventService->signedOut($event);
    }
}
