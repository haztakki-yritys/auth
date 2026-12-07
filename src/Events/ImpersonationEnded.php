<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

class ImpersonationEnded extends ImpersonationEvent
{
    public function type(): string
    {
        return 'impersonation_ended';
    }
}
