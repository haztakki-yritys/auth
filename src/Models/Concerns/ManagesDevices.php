<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Support\CurrentDevice;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\App;

trait ManagesDevices
{
    /**
     * @return Collection<int, DeviceSession>
     */
    public function activeDevices(): Collection
    {
        return App::make(DeviceSessionService::class)->active($this);
    }

    public function currentDevice(): ?DeviceSession
    {
        return CurrentDevice::for($this);
    }

    public function signOutDevice(DeviceSession|string $device, ?string $note = null): bool
    {
        return App::make(AccountSecurityService::class)->signOutDevice($this, $device, note: $note);
    }

    public function signOutOtherDevices(): void
    {
        App::make(AccountSecurityService::class)->signOutOtherDevices($this, CurrentDevice::for($this), SignOutReason::SignedOut);
    }
}
