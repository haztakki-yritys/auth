<?php

declare(strict_types=1);

namespace Haztakki\Auth\Listeners;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\PasskeyChange;
use Haztakki\Auth\Models\User;
use Laravel\Passkeys\Events\PasskeyDeleted;
use Laravel\Passkeys\Events\PasskeyRegistered;

/**
 * @internal
 */
class NotifyPasskeyChanged
{
    public function handle(PasskeyRegistered|PasskeyDeleted $event): void
    {
        if ($event->user instanceof User) {
            $event->user->notify(AuthConfiguration::notification('passkey_changed', $event instanceof PasskeyRegistered ? PasskeyChange::Added : PasskeyChange::Removed, $event->passkey->name));
        }
    }
}
