<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\URL;

class ConfirmEmailChange extends QueuedMailNotification
{
    public function __construct(public string $email) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->subject(Lang::get('Confirm your new email address'))
            ->line(Lang::get('Confirm that you want to change your email address to :email.', [
                'email' => $this->email,
            ]))
            ->action(Lang::get('Confirm your new email address'), $this->confirmationUrl($notifiable))
            ->line(Lang::get('This link expires in :count minutes.', [
                'count' => AuthConfig::integer('email_changes.expire'),
            ]))
            ->line(Lang::get('If you didn\'t ask for this, reset your password now.'));
    }

    protected function confirmationUrl(object $notifiable): string
    {
        return URL::temporarySignedRoute(AuthConfig::routeName('confirm_email_change'), Date::now()->addMinutes(AuthConfig::integer('email_changes.expire')), [
            'user' => $notifiable instanceof User ? $notifiable->identifier() : null,
            'email' => $this->email,
        ]);
    }
}
