<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Haztakki\Auth\Support\PhoneNumber;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class PhoneChangeCancelled extends QueuedMailNotification
{
    public function __construct(public string $phone) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice(Lang::get('haztakki-auth::emails.phone_change_cancelled.subject'))
            ->details([
                Lang::get('haztakki-auth::emails.phone_change_cancelled.number') => PhoneNumber::masked($this->phone),
            ])
            ->resetPasswordAction();
    }
}
