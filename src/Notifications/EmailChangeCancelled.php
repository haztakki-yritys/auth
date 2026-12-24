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
            ->notice(Lang::get('haztakki-auth::emails.email_change_cancelled.subject'))
            ->details([
                Lang::get('haztakki-auth::emails.email_change_cancelled.address') => $this->email,
            ])
            ->resetPasswordAction();
    }
}
