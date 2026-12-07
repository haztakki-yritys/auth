<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Haztakki\Auth\Services\ProfileService;
use Illuminate\Support\Facades\App;

trait ManagesProfile
{
    /**
     * @param  array{name: string, email: string, phone?: string|null}  $input
     */
    public function updateProfile(array $input): void
    {
        App::make(ProfileService::class)->update($this, $input);
    }

    public function resendEmailVerification(): void
    {
        App::make(ProfileService::class)->resendEmailVerification($this);
    }

    public function resendEmailChangeConfirmation(): void
    {
        App::make(ProfileService::class)->resendEmailChangeConfirmation($this);
    }

    public function cancelEmailChange(): bool
    {
        return App::make(ProfileService::class)->cancelEmailChange($this);
    }

    public function requestPhoneRemoval(): void
    {
        App::make(ProfileService::class)->requestPhoneRemoval($this);
    }

    public function verifyPhone(string $code): void
    {
        App::make(ProfileService::class)->verifyPhone($this, $code);
    }

    public function resendPhoneVerification(): void
    {
        App::make(ProfileService::class)->resendPhoneVerification($this);
    }

    public function cancelPhoneChange(): bool
    {
        return App::make(ProfileService::class)->cancelPhoneChange($this);
    }
}
