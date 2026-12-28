<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Middleware;

use Closure;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\SignOutNoticeService;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Http\Request;
use Illuminate\Routing\Route as RoutingRoute;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Redirect;
use Illuminate\Support\Facades\Route;
use Symfony\Component\HttpFoundation\Response;

class HandleRemoteSignOut
{
    public function __construct(
        protected SignOutNoticeService $signOutNoticeService,
        protected ImpersonationService $impersonationService,
        protected SignInService $signInService,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        if (! $request->hasSession()) {
            return $next($request);
        }

        if ($this->impersonationService->endIfAdministratorChanged()) {
            return Redirect::to(AuthConfig::route('login', [
                'signed_out' => SignOutReason::SignedOut->value,
            ]));
        }

        $signOut = $this->signOutNoticeService->forCurrentSession($request->session());

        if ($signOut === null) {
            return $next($request);
        }

        $this->signInService->signOutThisDevice();

        // A player sharing the session carries on. Only the configured guard's pages redirect, and its
        // sign-in page, where Laravel sends the person first when it finds nobody signed in.
        if (CurrentGuard::sharesSession() && ! $this->usesConfiguredGuard($request) && ! $this->isSignInPage($request)) {
            return $next($request);
        }

        return Redirect::to(AuthConfig::route('login', $this->loginParameters($signOut)));
    }

    protected function isSignInPage(Request $request): bool
    {
        return $request->isMethodSafe() && $request->routeIs(AuthConfig::routeName('login'));
    }

    // Auth's middleware may have chosen the guard already. If not, the route's middleware
    // is read with groups and aliases resolved, and Authenticate trying it first counts.
    protected function usesConfiguredGuard(Request $request): bool
    {
        if (Auth::getDefaultDriver() === AuthConfig::guard()) {
            return true;
        }

        $route = $request->route();

        if (! $route instanceof RoutingRoute) {
            return false;
        }

        foreach (Route::gatherRouteMiddleware($route) as $middleware) {
            if (! is_string($middleware) || ! str_contains($middleware, ':')) {
                continue;
            }

            [$class, $guards] = explode(':', $middleware, 2);

            // A route open to "auth:player,web" signs a player in first, so it isn't the configured guard's.
            if (is_a($class, Authenticate::class, true) && explode(',', $guards)[0] === AuthConfig::guard()) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  array{reason: SignOutReason, note: string|null}  $signOut
     * @return array<string, string>
     */
    protected function loginParameters(array $signOut): array
    {
        $parameters = [
            'signed_out' => $signOut['reason']->value,
        ];

        if ($signOut['note'] !== null) {
            $parameters['note'] = $this->signOutNoticeService->storeNote($signOut['note']);
        }

        return $parameters;
    }
}
