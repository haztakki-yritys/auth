<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Middleware;

use Closure;
use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\TokenGuards;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Response as ResponseFactory;
use Symfony\Component\HttpFoundation\Response;

// For what an administrator must never do as someone else, such as changing their password or deleting their account.
class RefuseWhileImpersonating
{
    public function __construct(protected ImpersonationService $impersonationService) {}

    public function handle(Request $request, Closure $next): Response
    {
        // Read the token now, so the check holds even if this runs before the authentication middleware.
        foreach (TokenGuards::names() as $guard) {
            Auth::guard($guard)->user();
        }

        $byToken = CurrentDevice::token($request)?->isImpersonation() === true;

        if (! $byToken && ! $this->impersonationService->isImpersonating()) {
            return $next($request);
        }

        $message = Lang::get('haztakki-auth::impersonation.not_allowed');

        if ($request->expectsJson() || $byToken) {
            return ResponseFactory::json([
                'message' => $message,
                'code' => 'not_while_impersonating',
            ], 403);
        }

        App::abort(403, $message);
    }
}
