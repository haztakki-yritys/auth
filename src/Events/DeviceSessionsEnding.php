<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Models\DeviceSession;
use Illuminate\Foundation\Events\Dispatchable;
use Illuminate\Support\Collection;

/**
 * Dispatched just before device sessions are deleted, while their rows
 * can still be read, so the application can tidy up anything tied to
 * them. $signedOutHere is true when the person signed out on that
 * device, and false when it was signed out from somewhere else.
 */
class DeviceSessionsEnding
{
    use Dispatchable;

    /**
     * @param  Collection<int, DeviceSession>  $deviceSessions
     */
    public function __construct(
        public Collection $deviceSessions,
        public bool $signedOutHere,
    ) {}
}
