<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\Enums\PasskeyChange;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class PasskeyChanged extends QueuedMailNotification
{
    public function __construct(
        public PasskeyChange $change,
        public string $name,
    ) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice($this->change->subject())
            ->details([
                Lang::get('haztakki-auth::emails.passkey_changed.passkey') => $this->name,
            ])
            ->reviewSecurityAction();
    }
}
