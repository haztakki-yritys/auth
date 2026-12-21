<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Responses;

use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\SignInRedirectService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Redirect;
use Laravel\Passkeys\Contracts\PasskeyLoginResponse as PasskeyLoginResponseContract;
use Symfony\Component\HttpFoundation\Response;

class PasskeyLoginResponse implements PasskeyLoginResponseContract
{
    /**
     * @param  Request  $request
     */
    public function toResponse($request): Response
    {
        $user = CurrentGuard::user();

        if ($user instanceof User) {
            App::make(TwoFactorService::class)->secondFactorProven($user);
            App::make(SignInService::class)->recordSignIn($user, $request);
        }

        $destination = App::make(SignInRedirectService::class)->destination();

        if ($request->wantsJson()) {
            return new JsonResponse([
                'redirect' => $destination,
            ]);
        }

        return Redirect::to($destination);
    }
}
