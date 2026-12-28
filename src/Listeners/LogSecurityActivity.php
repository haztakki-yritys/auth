<?php

declare(strict_types=1);

namespace Haztakki\Auth\Listeners;

use Haztakki\Auth\Events\ImpersonationEvent;
use Haztakki\Auth\Events\SecurityActivity;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\SecurityLogService;
use Haztakki\Auth\Support\ApplicationGuard;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Auth\Events\Verified;
use Laravel\Passkeys\Events\PasskeyDeleted;
use Laravel\Passkeys\Events\PasskeyRegistered;

/**
 * @internal
 */
class LogSecurityActivity
{
    public function __construct(
        protected ApplicationGuard $applicationGuard,
        protected SecurityLogService $securityLogService,
    ) {}

    public function handle(SecurityActivity|Failed|PasswordReset|Verified|PasskeyRegistered|PasskeyDeleted $event): void
    {
        [$user, $type, $details] = match (true) {
            $event instanceof SecurityActivity => [$event->user(), $event->type(), $event->details()],
            $event instanceof Failed => [$this->applicationGuard->is($event->guard) ? $event->user : null, 'sign_in_failed', []],
            $event instanceof PasswordReset => [$event->user, 'password_reset', []],
            $event instanceof Verified => [$event->user, 'email_verified', []],
            $event instanceof PasskeyRegistered => [$event->user, 'passkey_added', ['name' => $event->passkey->name]],
            $event instanceof PasskeyDeleted => [$event->user, 'passkey_removed', ['name' => $event->passkey->name]],
        };

        if ($user instanceof User) {
            $this->securityLogService->record($user, $type, $details, $event instanceof ImpersonationEvent ? $event->impersonator : null);
        }
    }
}
