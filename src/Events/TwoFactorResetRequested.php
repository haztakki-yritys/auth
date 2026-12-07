<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Carbon\CarbonInterface;
use Haztakki\Auth\Models\User;

class TwoFactorResetRequested extends SecurityActivityEvent
{
    public function __construct(
        User $user,
        public CarbonInterface $availableAt,
    ) {
        parent::__construct($user);
    }

    public function details(): array
    {
        return ['available_at' => $this->availableAt->toIso8601String()];
    }

    public function type(): string
    {
        return 'two_factor_reset_requested';
    }
}
