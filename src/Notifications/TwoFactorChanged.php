<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\Enums\TwoFactorChange;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;

class TwoFactorChanged extends QueuedMailNotification
{
    public function __construct(public TwoFactorChange $change) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice($this->change->subject())
            ->reviewSecurityAction();
    }
}
