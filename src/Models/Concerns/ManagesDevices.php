<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\DeviceSessionService;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Session;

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
        return App::make(DeviceSessionService::class)->current($this, Session::getId());
    }

    public function signOutDevice(DeviceSession|string $device, ?string $note = null): bool
    {
        return App::make(AccountSecurityService::class)->signOutDevice($this, $device, note: $note);
    }

    public function signOutOtherDevices(): void
    {
        App::make(AccountSecurityService::class)->signOutOtherDevices($this, Session::getId(), SignOutReason::SignedOut);
    }
}
