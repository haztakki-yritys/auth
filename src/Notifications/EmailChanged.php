<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class EmailChanged extends QueuedMailNotification
{
    public function __construct(
        public string $oldEmail,
        public string $newEmail,
        public ?string $reclaimUrl = null,
    ) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice(Lang::get('Your email address was changed'))
            ->details([
                Lang::get('Old address') => $this->oldEmail,
                Lang::get('New address') => $this->newEmail,
            ])
            ->when($this->reclaimUrl, $this->reclaimAction(...));
    }

    protected function reclaimAction(UnbrandedMailMessage $message, string $url): UnbrandedMailMessage
    {
        return $message
            ->line(Lang::get('If you didn\'t do this, secure your account now.'))
            ->action(Lang::get('Secure your account'), $url)
            ->linkExpiresIn(AuthConfig::integer('email_changes.reclaim_expiry_in_minutes'));
    }
}
