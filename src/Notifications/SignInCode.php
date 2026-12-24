<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class SignInCode extends QueuedMailNotification
{
    public function __construct(
        public OneTimeCodePurpose $purpose,
        public string $code,
    ) {}

    public function toMail(object $notifiable): MailMessage
    {
        $message = (new UnbrandedMailMessage)
            ->notice(Lang::get($this->purpose === OneTimeCodePurpose::NewDevice
                ? 'haztakki-auth::emails.sign_in_code.subjects.new_device'
                : 'haztakki-auth::emails.sign_in_code.subjects.sign_in'))
            ->line(Lang::choice('haztakki-auth::emails.sign_in_code.code', AuthConfiguration::integer('one_time_codes.expiry_in_minutes'), [
                'code' => $this->code,
            ]));

        return $this->purpose === OneTimeCodePurpose::NewDevice
            ? $message->resetPasswordAction(Lang::get('haztakki-auth::emails.sign_in_code.warning'))
            : $message->line(Lang::get('haztakki-auth::emails.ignore'));
    }
}
