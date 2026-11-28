<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class EmailChangeCancelled extends QueuedMailNotification
{
    public function __construct(public string $email) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice(Lang::get('Your email address change was cancelled'))
            ->details([
                Lang::get('Requested address') => $this->email,
            ])
            ->resetPasswordAction();
    }
}
