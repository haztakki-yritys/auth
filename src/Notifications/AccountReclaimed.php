<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class AccountReclaimed extends QueuedMailNotification
{
    public function __construct(public string $email) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice(Lang::get('haztakki-auth::emails.account_reclaimed.subject'))
            ->details([
                Lang::get('haztakki-auth::emails.account_reclaimed.address') => $this->email,
            ])
            ->line(Lang::get('haztakki-auth::emails.account_reclaimed.signed_out'));
    }
}
