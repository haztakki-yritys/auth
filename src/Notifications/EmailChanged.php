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
        public ?string $oldEmail,
        public string $newEmail,
        public ?string $reclaimUrl = null,
    ) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice(Lang::get('haztakki-auth::emails.email_changed.subject'))
            ->details([
                ...$this->oldEmail === null ? [] : [Lang::get('haztakki-auth::emails.email_changed.old_address') => $this->oldEmail],
                Lang::get('haztakki-auth::emails.email_changed.new_address') => $this->newEmail,
            ])
            ->when($this->reclaimUrl, $this->reclaimAction(...));
    }

    protected function reclaimAction(UnbrandedMailMessage $message, string $url): UnbrandedMailMessage
    {
        return $message->line(Lang::get('haztakki-auth::emails.email_changed.warning'))
            ->action(Lang::get('haztakki-auth::emails.email_changed.action'), $url)
            ->linkExpiresIn(AuthConfig::integer('email_changes.reclaim_expiry_in_minutes'));
    }
}
