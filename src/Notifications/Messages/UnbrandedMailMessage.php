<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications\Messages;

use Haztakki\Auth\AuthConfig;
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
            ->line($warning ?? Lang::get('If you didn\'t do this, reset your password now.'))
            ->action(Lang::get('Reset your password'), EmailUrl::route('password_request'));
    }

    public function reviewSecurityAction(): static
    {
        return $this
            ->line(Lang::get('If you didn\'t do this, review your security settings now.'))
            ->action(Lang::get('Review your security settings'), EmailUrl::route('security'));
    }

    public function linkExpiresIn(int $minutes): static
    {
        return $this->line(match (true) {
            $minutes % (60 * 24) === 0 => Lang::choice('This link expires in :count day.|This link expires in :count days.', intdiv($minutes, 60 * 24)),
            $minutes % 60 === 0 => Lang::choice('This link expires in :count hour.|This link expires in :count hours.', intdiv($minutes, 60)),
            default => Lang::choice('This link expires in :count minute.|This link expires in :count minutes.', $minutes),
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
        return AuthConfig::string('mail.views.'.$format);
    }
}
