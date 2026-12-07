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
            ->notice(Lang::get('Your account was reclaimed by its previous email address'))
            ->details([
                Lang::get('Address now on the account') => $this->email,
            ])
            ->line(Lang::get('The account was signed out everywhere and its password was replaced.'));
    }
}
