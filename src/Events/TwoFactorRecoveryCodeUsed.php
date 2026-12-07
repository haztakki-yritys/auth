<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Models\User;

class TwoFactorRecoveryCodeUsed extends SecurityActivityEvent
{
    public function __construct(
        User $user,
        public int $remaining,
    ) {
        parent::__construct($user);
    }

    public function details(): array
    {
        return ['remaining' => $this->remaining];
    }

    public function type(): string
    {
        return 'two_factor_recovery_code_used';
    }
}
