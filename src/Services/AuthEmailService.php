<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Haztakki\Auth\Support\EmailUrl;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Lang;

/**
 * @internal
 */
class AuthEmailService
{
    public function verificationUrl(User $notifiable): string
    {
        return EmailUrl::signed('email_verify', $notifiable, $this->verificationExpiresAt(), [
            'hash' => $this->verificationHash($notifiable),
        ]);
    }

    public function verificationHash(User $user): string
    {
        return sha1($user->getEmailForVerification());
    }

    public function verifyEmailMessage(User $notifiable, string $url): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->subject(Lang::get('haztakki-auth::emails.verify_email.subject'))
            ->line(Lang::get('haztakki-auth::emails.verify_email.introduction'))
            ->action(Lang::get('haztakki-auth::emails.verify_email.action'), $url)
            ->linkExpiresIn(AuthConfiguration::integer('email_verification.expiry_in_minutes'))
            ->line(Lang::get('haztakki-auth::emails.verify_email.ignore'));
    }

    public function resetUrl(User $notifiable, string $token): string
    {
        return EmailUrl::route('password_reset', [
            'token' => $token,
            'email' => $notifiable->getEmailForPasswordReset(),
        ]);
    }

    public function resetPasswordMessage(User $notifiable, string $token): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->subject(Lang::get('haztakki-auth::emails.reset_password.subject'))
            ->line(Lang::get('haztakki-auth::emails.reset_password.introduction'))
            ->action(Lang::get('haztakki-auth::emails.reset_password.action'), $this->resetUrl($notifiable, $token))
            ->linkExpiresIn($this->resetLinkLifetimeInMinutes())
            ->line(Lang::get('haztakki-auth::emails.ignore'));
    }

    protected function verificationExpiresAt(): CarbonInterface
    {
        return Date::now()->addMinutes(AuthConfiguration::integer('email_verification.expiry_in_minutes'));
    }

    protected function resetLinkLifetimeInMinutes(): int
    {
        $broker = AuthConfiguration::passwordBroker() ?? Config::string('auth.defaults.passwords');

        return Config::integer('auth.passwords.'.$broker.'.expire');
    }
}
