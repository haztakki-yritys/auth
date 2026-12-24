<?php

declare(strict_types=1);

namespace Haztakki\Auth\Listeners;

use Haztakki\Auth\Services\AuthenticationEventService;
use Illuminate\Auth\Events\Login;

/**
 * @internal
 */
class HandleSignIn
{
    public function __construct(protected AuthenticationEventService $authenticationEventService) {}

    public function handle(Login $event): void
    {
        $this->authenticationEventService->signedIn($event);
    }
}
