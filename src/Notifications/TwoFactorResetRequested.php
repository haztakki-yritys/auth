<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Carbon\CarbonInterface;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Haztakki\Auth\Support\MailTime;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class TwoFactorResetRequested extends QueuedMailNotification
{
    public function __construct(
        public CarbonInterface $availableAt,
        public string $cancelUrl,
    ) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice(Lang::get('haztakki-auth::emails.two_factor_reset_requested.subject'))
            ->line(Lang::get('haztakki-auth::emails.two_factor_reset_requested.available_at', [
                'time' => MailTime::format($this->availableAt, $notifiable),
            ]))
            ->line(Lang::get('haztakki-auth::emails.two_factor_reset_requested.warning'))
            ->action(Lang::get('haztakki-auth::emails.two_factor_reset_requested.action'), $this->cancelUrl);
    }
}
