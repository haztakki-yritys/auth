<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\AccountDeletionService;
use Illuminate\Support\Facades\App;

/**
 * @mixin User
 */
trait ManagesAccount
{
    public function scheduleDeletion(): void
    {
        App::make(AccountDeletionService::class)->schedule($this);
    }

    public function cancelDeletion(): bool
    {
        return App::make(AccountDeletionService::class)->cancel($this);
    }

    public function isScheduledForDeletion(): bool
    {
        return $this->deletion_scheduled_at !== null;
    }

    public function hasUnacceptedInvitation(): bool
    {
        return $this->invited_at !== null;
    }
}
