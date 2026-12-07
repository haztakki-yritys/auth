<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Carbon\CarbonInterface;
use Haztakki\Auth\Models\User;

class AccountDeletionScheduled extends SecurityActivityEvent
{
    public function __construct(
        User $user,
        public CarbonInterface $deletesAt,
    ) {
        parent::__construct($user);
    }

    public function details(): array
    {
        return ['deletes_at' => $this->deletesAt->toIso8601String()];
    }

    public function type(): string
    {
        return 'account_deletion_scheduled';
    }
}
