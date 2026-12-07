<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class ConfirmEmailChange extends QueuedMailNotification
{
    public function __construct(public string $email, public string $url) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->subject(Lang::get('Confirm your new email address'))
            ->line(Lang::get('Confirm that you want to use :email for your account.', [
                'email' => $this->email,
            ]))
            ->action(Lang::get('Confirm your new email address'), $this->url)
            ->linkExpiresIn(AuthConfig::integer('email_changes.expiry_in_minutes'))
            ->line(Lang::get('If you didn\'t ask for this, you can ignore this email.'));
    }
}
