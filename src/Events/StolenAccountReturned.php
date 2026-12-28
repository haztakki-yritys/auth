<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Models\User;

class StolenAccountReturned extends SecurityActivityEvent
{
    /**
     * @param  list<string>  $removed
     */
    public function __construct(
        User $user,
        public string $email,
        public array $removed = [],
    ) {
        parent::__construct($user);
    }

    public function details(): array
    {
        return ['email' => $this->email, 'removed' => $this->removed];
    }

    public function type(): string
    {
        return 'stolen_account_returned';
    }
}
