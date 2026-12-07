<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Carbon\CarbonInterface;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Haztakki\Auth\Support\EmailUrl;
use Haztakki\Auth\Support\MailTime;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class AccountDeletionScheduled extends QueuedMailNotification
{
    public function __construct(public CarbonInterface $deletesAt) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice(Lang::get('Your account will be deleted'))
            ->line(Lang::get('It will be deleted on :date. Until then, you can sign in and keep it.', [
                'date' => MailTime::date($this->deletesAt),
            ]))
            ->line(Lang::get('If you didn\'t ask for this, sign in and keep your account, then reset your password.'))
            ->action(Lang::get('Sign in'), EmailUrl::route('login'));
    }
}
