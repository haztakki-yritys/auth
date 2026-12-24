<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Carbon\CarbonInterface;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Haztakki\Auth\Support\MailTime;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class TwoFactorResetReady extends QueuedMailNotification
{
    public function __construct(
        public CarbonInterface $lapsesAt,
        public string $completeUrl,
    ) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice(Lang::get('haztakki-auth::emails.two_factor_reset_ready.subject'))
            ->line(Lang::get('haztakki-auth::emails.two_factor_reset_ready.lapses_at', [
                'time' => MailTime::format($this->lapsesAt, $notifiable),
            ]))
            ->line(Lang::get('haztakki-auth::emails.two_factor_reset_ready.warning'))
            ->action(Lang::get('haztakki-auth::emails.two_factor_reset_ready.action'), $this->completeUrl);
    }
}
