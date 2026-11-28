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
        public ?string $undoUrl = null,
    ) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice(Lang::get('Your email address was changed'))
            ->details([
                Lang::get('Old address') => $this->oldEmail,
                Lang::get('New address') => $this->newEmail,
            ])
            ->when($this->undoUrl, $this->undoAction(...));
    }

    /**
     * Only the copy sent to the old address can undo the change, since
     * whoever made it may now hold the new address and the password.
     */
    protected function undoAction(UnbrandedMailMessage $message, string $url): UnbrandedMailMessage
    {
        return $message
            ->line(Lang::get('If you didn\'t do this, secure your account now.'))
            ->action(Lang::get('Secure your account'), $url)
            ->line(Lang::get('This link expires in :count days.', [
                'count' => intdiv(AuthConfig::integer('email_changes.undo_expire'), 60 * 24),
            ]));
    }
}
