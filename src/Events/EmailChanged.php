<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Models\User;

class EmailChanged extends SecurityActivityEvent
{
    public function __construct(
        User $user,
        public ?string $oldEmail,
        public string $newEmail,
    ) {
        parent::__construct($user);
    }

    public function details(): array
    {
        return ['old_email' => $this->oldEmail, 'new_email' => $this->newEmail];
    }

    public function type(): string
    {
        return 'email_changed';
    }
}
