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
            ->notice(Lang::get('Turn off two-factor authentication'))
            ->line(Lang::get('You can now turn off two-factor authentication. The link works until :time.', [
                'time' => MailTime::format($this->lapsesAt),
            ]))
            ->line(Lang::get('If this wasn\'t you, don\'t use the link, and reset your password.'))
            ->action(Lang::get('Turn off two-factor authentication'), $this->completeUrl);
    }
}
