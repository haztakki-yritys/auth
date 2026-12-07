<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

class AccountDeletionCancelled extends SecurityActivityEvent
{
    public function type(): string
    {
        return 'account_deletion_cancelled';
    }
}
