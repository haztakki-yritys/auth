<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\AuthConfig;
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
            ->notice(Lang::get('You\'ve been invited to :app', [
                'app' => Config::string('app.name'),
            ]))
            ->line(Lang::get('The link lasts :days days.', [
                'days' => AuthConfig::integer('invitations.expiry_in_days'),
            ]))
            ->action(Lang::get('Set up your account'), $this->url);
    }
}
