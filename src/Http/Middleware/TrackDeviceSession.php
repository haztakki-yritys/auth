<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Middleware;

use Closure;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\SignOutNoticeService;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class TrackDeviceSession
{
    public function __construct(
        protected DeviceSessionService $deviceSessionService,
        protected SignOutNoticeService $signOutNoticeService,
        protected SignInService $signInService,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $user = CurrentGuard::user();

        if ($user instanceof User) {
            $this->deviceSessionService->start($user, $request);
        }

        $sessionId = $request->hasSession() ? $request->session()->getId() : null;

        $response = $next($request);

        if ($sessionId !== null && $request->session()->getId() !== $sessionId && CurrentGuard::sharesSession()) {
            $this->followSession($request, $sessionId);
        }

        return $response;
    }

    // A player signing in gives the session a new ID. A sign-out sent to the old ID during this
    // request happens now. The row moves first, so a sign-out the check misses finds it moved.
    protected function followSession(Request $request, string $previousId): void
    {
        $user = CurrentGuard::user();

        if (! $user instanceof User) {
            return;
        }

        $this->deviceSessionService->follow($user, $request);

        $signOut = $this->signOutNoticeService->forSession($previousId) ?? $this->signOutNoticeService->forCurrentSession($request->session());

        if ($signOut === null) {
            return;
        }

        $this->signInService->signOutThisDevice();

        $this->signOutNoticeService->record($request->session()->getId(), $signOut['reason'], $signOut['note']);
    }
}
