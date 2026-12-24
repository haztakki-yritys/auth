<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Models\User;

class SocialAccountUnlinked extends SecurityActivityEvent
{
    public function __construct(User $user, public string $provider)
    {
        parent::__construct($user);
    }

    public function type(): string
    {
        return 'social_account_unlinked';
    }

    /**
     * @return array<string, string>
     */
    public function details(): array
    {
        return [
            'provider' => $this->provider,
        ];
    }
}
