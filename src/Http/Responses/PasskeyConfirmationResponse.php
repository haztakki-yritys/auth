<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Responses;

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Http\Request;
use Laravel\Passkeys\Http\Responses\PasskeyConfirmationResponse as BasePasskeyConfirmationResponse;
use Symfony\Component\HttpFoundation\Response;

class PasskeyConfirmationResponse extends BasePasskeyConfirmationResponse
{
    public function __construct(
        protected readonly TwoFactorService $twoFactorService,
        protected readonly IdentityConfirmationService $identityConfirmationService,
    ) {}

    /**
     * @param  Request  $request
     */
    public function toResponse($request): Response
    {
        $user = CurrentGuard::user();

        if ($user instanceof User) {
            $this->twoFactorService->secondFactorProven($user);

            $this->identityConfirmationService->markConfirmed($user, ConfirmationMethod::Passkey);
        }

        return parent::toResponse($request);
    }
}
