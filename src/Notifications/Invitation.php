<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Lang;

class Invitation extends QueuedMailNotification
{
    public function __construct(public string $url) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice(Lang::get('haztakki-auth::emails.invitation.subject', [
                'app' => Config::string('app.name'),
            ]))
            ->line(Lang::choice('haztakki-auth::emails.invitation.expiry', AuthConfiguration::integer('invitations.expiry_in_days')))
            ->action(Lang::get('haztakki-auth::emails.invitation.action'), $this->url);
    }
}
