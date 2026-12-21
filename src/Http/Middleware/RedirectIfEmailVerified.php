<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Middleware;

use Closure;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\SignInRedirectService;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;
use Symfony\Component\HttpFoundation\Response;

class RedirectIfEmailVerified
{
    public function __construct(protected SignInRedirectService $signInRedirectService) {}

    public function handle(Request $request, Closure $next): Response
    {
        $user = CurrentGuard::user();

        if ($user instanceof User && $user->hasVerifiedEmail()) {
            return Redirect::to($this->signInRedirectService->home());
        }

        return $next($request);
    }
}
