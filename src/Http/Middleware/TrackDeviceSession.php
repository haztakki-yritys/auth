<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Middleware;

use Closure;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\DeviceSessionService;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class TrackDeviceSession
{
    public function __construct(protected DeviceSessionService $deviceSessionService) {}

    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();

        if ($user instanceof User && $request->hasSession()) {
            $this->deviceSessionService->touch(
                $user,
                $request->session()->getId(),
                $request->ip(),
                $request->userAgent(),
            );
        }

        return $next($request);
    }
}
