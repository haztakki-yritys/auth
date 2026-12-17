<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\Errors;
use Illuminate\Support\Facades\Auth;
use SensitiveParameter;

class IdentityConfirmationService
{
    public function __construct(
        protected ThrottleService $throttleService,
        protected TwoFactorService $twoFactorService,
        protected ConfirmationSession $confirmationSession,
    ) {}

    public function confirmPassword(User $user, #[SensitiveParameter] string $password): void
    {
        $this->throttleService->hitAll($this->confirmationSession->limiters($user), 'password');

        if (! Auth::getProvider()->validateCredentials($user, ['password' => $password])) {
            throw Errors::on('password', 'The password is incorrect.');
        }

        $this->confirmationSession->markConfirmed($user, ConfirmationMethod::Password);
    }

    public function confirmTwoFactorCode(User $user, #[SensitiveParameter] string $code): void
    {
        $this->throttleService->hitAll($this->confirmationSession->limiters($user), 'code');

        if (! $this->twoFactorService->isEnabledFor($user) || ! $this->twoFactorService->verifyCodeOrRecoveryCode($user, $code)) {
            throw Errors::codeIncorrect();
        }

        $this->confirmationSession->markConfirmed($user, ConfirmationMethod::TwoFactor);
    }

    public function isConfirmed(User $user): bool
    {
        return $this->confirmationSession->isConfirmed($user);
    }

    public function isConfirmedWithSecondFactor(User $user): bool
    {
        return $this->confirmationSession->isConfirmedWithSecondFactor($user);
    }

    public function markConfirmed(User $user, ConfirmationMethod $method): void
    {
        $this->confirmationSession->markConfirmed($user, $method);
    }
}
