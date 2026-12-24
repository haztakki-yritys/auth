<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\Enums\PhoneChange;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Haztakki\Auth\Support\PhoneNumber;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class PhoneChanged extends QueuedMailNotification
{
    public function __construct(
        public PhoneChange $change,
        public string $phone,
    ) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice($this->change->subject())
            ->details([
                Lang::get('haztakki-auth::emails.phone_changed.number') => PhoneNumber::masked($this->phone),
            ])
            ->resetPasswordAction();
    }
}
