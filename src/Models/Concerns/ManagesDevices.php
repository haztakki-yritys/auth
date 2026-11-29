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

/**
 * The person's signed-in devices. The device they're using now is never
 * signed out from here, so they can't lock themselves out by mistake.
 */
trait ManagesDevices
{
    /**
     * @return Collection<int, DeviceSession>
     */
    public function activeDevices(): Collection
    {
        return App::make(DeviceSessionService::class)->active($this);
    }

    /**
     * The device in use now. Pass its identifier to the page, so it can tell
     * whether a "sessions.signed-out" broadcast is about this browser.
     */
    public function currentDevice(): ?DeviceSession
    {
        return App::make(DeviceSessionService::class)->current($this, Session::getId());
    }

    /**
     * Takes the device's configured identifier. The note is shown on the
     * signed-out device, such as "Lost phone".
     */
    public function signOutDevice(string $identifier, ?string $note = null): void
    {
        App::make(AccountSecurityService::class)->signOutDevice($this, $identifier, Session::getId(), $note);
    }

    public function signOutOtherDevices(): void
    {
        App::make(AccountSecurityService::class)->signOutOtherDevices($this, Session::getId(), SignOutReason::SignedOut);
    }
}
