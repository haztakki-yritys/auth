<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class ConfirmEmailChange extends QueuedMailNotification
{
    public function __construct(public string $email, public string $url) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->subject(Lang::get('haztakki-auth::emails.confirm_email_change.subject'))
            ->line(Lang::get('haztakki-auth::emails.confirm_email_change.address', [
                'email' => $this->email,
            ]))
            ->action(Lang::get('haztakki-auth::emails.confirm_email_change.action'), $this->url)
            ->linkExpiresIn(AuthConfiguration::integer('email_changes.expiry_in_minutes'))
            ->line(Lang::get('haztakki-auth::emails.ignore'));
    }
}
