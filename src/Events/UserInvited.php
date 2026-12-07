<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Enums\InvitationMethod;
use Haztakki\Auth\Models\User;

class UserInvited extends SecurityActivityEvent
{
    public function __construct(
        User $user,
        public ?User $invitedBy,
        public InvitationMethod $via = InvitationMethod::Email,
    ) {
        parent::__construct($user);
    }

    public function details(): array
    {
        return [
            'invited_by' => $this->invitedBy?->identifier(),
            'via' => $this->via->value,
        ];
    }

    public function type(): string
    {
        return 'user_invited';
    }
}
