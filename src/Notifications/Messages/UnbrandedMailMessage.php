<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications\Messages;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Support\EmailUrl;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;

class UnbrandedMailMessage extends MailMessage
{
    public function __construct()
    {
        $this->view([
            'html' => $this->configuredView('html'),
            'text' => $this->configuredView('text'),
        ]);
    }

    public function notice(string $summary): static
    {
        return $this
            ->subject($summary)
            ->line($summary.'.');
    }

    public function resetPasswordAction(?string $warning = null): static
    {
        return $this
            ->line($warning ?? Lang::get('haztakki-auth::emails.reset_password_prompt.warning'))
            ->action(Lang::get('haztakki-auth::emails.reset_password_prompt.action'), EmailUrl::route('password_request'));
    }

    public function reviewSecurityAction(): static
    {
        return $this
            ->line(Lang::get('haztakki-auth::emails.review_security_prompt.warning'))
            ->action(Lang::get('haztakki-auth::emails.review_security_prompt.action'), EmailUrl::route('security'));
    }

    public function linkExpiresIn(int $minutes): static
    {
        return $this->line(match (true) {
            $minutes % (60 * 24) === 0 => Lang::choice('haztakki-auth::emails.link_expiry.days', intdiv($minutes, 60 * 24)),
            $minutes % 60 === 0 => Lang::choice('haztakki-auth::emails.link_expiry.hours', intdiv($minutes, 60)),
            default => Lang::choice('haztakki-auth::emails.link_expiry.minutes', $minutes),
        });
    }

    /**
     * @param  array<string, string>  $rows
     */
    public function details(array $rows): static
    {
        return $this->line(new MailDetails($rows));
    }

    /**
     * @return view-string
     */
    protected function configuredView(string $format): string
    {
        /**
         * @var view-string
         */
        return AuthConfiguration::string('mail.views.'.$format);
    }
}
