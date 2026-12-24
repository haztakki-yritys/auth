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
            ->notice(Lang::get('haztakki-auth::emails.account_deletion_scheduled.subject'))
            ->line(Lang::get('haztakki-auth::emails.account_deletion_scheduled.deletes_on', [
                'date' => MailTime::date($this->deletesAt, $notifiable),
            ]))
            ->line(Lang::get('haztakki-auth::emails.account_deletion_scheduled.warning'))
            ->action(Lang::get('haztakki-auth::emails.account_deletion_scheduled.action'), EmailUrl::route('login'));
    }
}
