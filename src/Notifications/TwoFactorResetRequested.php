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
            ->notice(Lang::get('Someone asked to turn off two-factor authentication'))
            ->line(Lang::get('It can be turned off after :time, from a link sent to this address.', [
                'time' => MailTime::format($this->availableAt),
            ]))
            ->line(Lang::get('If this wasn\'t you, cancel it now and reset your password.'))
            ->action(Lang::get('Cancel'), $this->cancelUrl);
    }
}
