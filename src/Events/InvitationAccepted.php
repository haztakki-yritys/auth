<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

class InvitationAccepted extends SecurityActivityEvent
{
    public function type(): string
    {
        return 'invitation_accepted';
    }
}
