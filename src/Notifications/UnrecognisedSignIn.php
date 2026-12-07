<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications;

use Carbon\CarbonInterface;
use Haztakki\Auth\Enums\UnrecognisedSignInReason;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Haztakki\Auth\Support\DeviceName;
use Haztakki\Auth\Support\MailTime;
use Haztakki\Auth\Support\Strings;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Lang;
use Locale;

class UnrecognisedSignIn extends QueuedMailNotification
{
    public function __construct(
        public UnrecognisedSignInReason $reason,
        public CarbonInterface $signedInAt,
        public ?string $ip,
        public ?string $userAgent,
        public ?string $country,
    ) {}

    public function toMail(object $notifiable): MailMessage
    {
        return (new UnbrandedMailMessage)
            ->notice($this->summary())
            ->details($this->details())
            ->resetPasswordAction(Lang::get('If this wasn\'t you, reset your password now.'));
    }

    protected function summary(): string
    {
        return $this->reason === UnrecognisedSignInReason::Location && $this->location() !== null
            ? Lang::get('New sign-in from a new country')
            : Lang::get('New sign-in from a new device');
    }

    /**
     * @return array<string, string>
     */
    protected function details(): array
    {
        return array_filter([
            Lang::get('Time') => $this->time(),
            Lang::get('IP address') => $this->ip,
            Lang::get('Device') => DeviceName::fromUserAgent($this->userAgent),
            Lang::get('Location') => $this->location(),
        ], is_string(...));
    }

    protected function time(): string
    {
        return MailTime::format($this->signedInAt);
    }

    protected function location(): ?string
    {
        if (! is_string($this->country) || preg_match('/^[A-Za-z]{2}$/', $this->country) !== 1) {
            return null;
        }

        $name = Locale::getDisplayRegion('-' . $this->country, App::getLocale());

        return $this->flag() . ' ' . (Strings::filled($name) ?? strtoupper($this->country));
    }

    protected function flag(): string
    {
        return implode('', array_map(
            fn (string $letter): string => (string) mb_chr(0x1F1E6 + ord($letter) - ord('A')),
            str_split(strtoupper((string) $this->country)),
        ));
    }
}
