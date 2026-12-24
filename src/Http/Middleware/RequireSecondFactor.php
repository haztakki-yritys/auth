<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Middleware;

use Closure;
use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Redirect;
use Illuminate\Support\Facades\Response as ResponseFactory;
use Symfony\Component\HttpFoundation\Response;

class RequireSecondFactor
{
    public function __construct(protected IdentityConfirmationService $identityConfirmationService) {}

    public function handle(Request $request, Closure $next): Response
    {
        $user = CurrentGuard::user();

        if (! $user instanceof User) {
            return $next($request);
        }

        $twoFactor = $user->hasTwoFactorEnabled();

        $confirmed = $twoFactor
            ? $this->identityConfirmationService->isConfirmedWithSecondFactor($user)
            : $this->identityConfirmationService->isConfirmed($user);

        if ($confirmed) {
            return $next($request);
        }

        // An application can't follow a redirect to a confirmation page, so it always gets JSON.
        if ($request->expectsJson() || CurrentDevice::isToken($request)) {
            return ResponseFactory::json([
                'message' => Lang::get('haztakki-auth::identity_confirmation.required'),
                'code' => 'identity_confirmation_required',
                'method' => $twoFactor ? 'second_factor' : 'password',
            ], 423);
        }

        return Redirect::guest(AuthConfiguration::route($twoFactor ? 'identity_confirm' : 'password_confirm'));
    }
}
