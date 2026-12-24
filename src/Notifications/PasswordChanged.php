<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class PasswordChanged extends QueuedMailNotification
{
    public function __construct(public SignOutReason $reason) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice(Lang::get($this->wasReset() ? 'haztakki-auth::emails.password_changed.subjects.reset' : 'haztakki-auth::emails.password_changed.subjects.changed'))
            ->when(Feature::DeviceSessions->isEnabled(), fn (UnbrandedMailMessage $message): UnbrandedMailMessage => $message->line(Lang::get('haztakki-auth::emails.password_changed.signed_out')))
            ->resetPasswordAction();
    }

    protected function wasReset(): bool
    {
        return $this->reason === SignOutReason::PasswordReset;
    }
}
