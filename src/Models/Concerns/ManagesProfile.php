<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Haztakki\Auth\Services\ProfileService;
use Illuminate\Support\Facades\App;

/**
 * Profile changes for a signed-in person, through ProfileService. A new
 * email address or phone number waits until it's confirmed.
 */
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
        App::make(ProfileService::class)->resendEmailConfirmation($this);
    }

    public function cancelEmailChange(): void
    {
        App::make(ProfileService::class)->cancelPendingEmail($this);
    }

    public function verifyPhone(string $code): void
    {
        App::make(ProfileService::class)->verifyPhone($this, $code);
    }

    public function resendPhoneVerification(): void
    {
        App::make(ProfileService::class)->resendPhoneVerification($this);
    }

    public function cancelPhoneChange(): void
    {
        App::make(ProfileService::class)->cancelPendingPhone($this);
    }
}
