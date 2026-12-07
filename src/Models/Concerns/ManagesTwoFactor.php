<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Haztakki\Auth\Services\TrustedDeviceService;
use Haztakki\Auth\Services\TwoFactorService;
use Illuminate\Support\Facades\App;

trait ManagesTwoFactor
{
    public function enableTwoFactor(bool $force = false): void
    {
        App::make(TwoFactorService::class)->enable($this, $force);
    }

    public function confirmTwoFactor(string $code): void
    {
        App::make(TwoFactorService::class)->confirm($this, $code);
    }

    public function disableTwoFactor(): void
    {
        App::make(TwoFactorService::class)->disable($this);
    }

    public function hasTwoFactorEnabled(): bool
    {
        return App::make(TwoFactorService::class)->isEnabledFor($this);
    }

    public function twoFactorQrCodeSvg(): string
    {
        return App::make(TwoFactorService::class)->qrCodeSvg($this);
    }

    public function twoFactorQrCodeUrl(): string
    {
        return App::make(TwoFactorService::class)->qrCodeUrl($this);
    }

    public function twoFactorSecret(): ?string
    {
        return App::make(TwoFactorService::class)->secret($this);
    }

    /**
     * @return list<string>
     */
    public function twoFactorRecoveryCodes(): array
    {
        return App::make(TwoFactorService::class)->recoveryCodes($this);
    }

    public function regenerateTwoFactorRecoveryCodes(): void
    {
        App::make(TwoFactorService::class)->regenerateRecoveryCodes($this);
    }

    public function verifyTwoFactorCode(string $code): bool
    {
        return App::make(TwoFactorService::class)->verify($this, $code);
    }

    public function verifyTwoFactorRecoveryCode(string $code): bool
    {
        return App::make(TwoFactorService::class)->verifyRecoveryCode($this, $code);
    }

    public function forgetTrustedDevices(): void
    {
        App::make(TrustedDeviceService::class)->forgetAllDevices($this);
    }
}
