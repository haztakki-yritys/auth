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
use Illuminate\Support\Facades\Redirect;
use Laravel\Passkeys\Contracts\PasskeyLoginResponse as PasskeyLoginResponseContract;
use Symfony\Component\HttpFoundation\Response;

class PasskeyLoginResponse implements PasskeyLoginResponseContract
{
    public function __construct(
        protected readonly TwoFactorService $twoFactorService,
        protected readonly SignInService $signInService,
        protected readonly SignInRedirectService $signInRedirectService,
    ) {}

    /**
     * @param  Request  $request
     */
    public function toResponse($request): Response
    {
        $user = CurrentGuard::user();

        if ($user instanceof User) {
            $this->twoFactorService->secondFactorProven($user);

            $this->signInService->recordSignIn($user, $request);
        }

        $destination = $this->signInRedirectService->destination();

        if ($request->wantsJson()) {
            return new JsonResponse([
                'redirect' => $destination,
            ]);
        }

        return Redirect::to($destination);
    }
}
