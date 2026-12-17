<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Enums\UnrecognisedSignInReason;
use Haztakki\Auth\Models\User;
use Illuminate\Contracts\Events\ShouldDispatchAfterCommit;

/**
 * Dispatched once the sign-in is saved, so listeners never hear of one that failed part-way.
 */
class SignedInFromNewDevice extends SecurityActivityEvent implements ShouldDispatchAfterCommit
{
    public function __construct(
        User $user,
        public UnrecognisedSignInReason $reason,
    ) {
        parent::__construct($user);
    }

    public function details(): array
    {
        return ['reason' => $this->reason->value];
    }

    public function type(): string
    {
        return 'signed_in_from_new_device';
    }
}
