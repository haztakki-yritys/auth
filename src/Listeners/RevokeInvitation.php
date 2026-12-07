<?php

declare(strict_types=1);

namespace Haztakki\Auth\Listeners;

use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\InvitationService;
use Illuminate\Auth\Events\PasswordReset;

/**
 * @internal
 */
class RevokeInvitation
{
    public function __construct(protected InvitationService $invitationService) {}

    // Revoked even with invitations off, so turning them back on can't revive an old link.
    public function handle(PasswordReset $event): void
    {
        if ($event->user instanceof User) {
            $this->invitationService->revoke($event->user);
        }
    }
}
