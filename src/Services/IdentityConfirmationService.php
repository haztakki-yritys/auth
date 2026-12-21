<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentGuard;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\PasskeyOptions;
use SensitiveParameter;

class IdentityConfirmationService
{
    public function __construct(
        protected ThrottleService $throttleService,
        protected TwoFactorService $twoFactorService,
        protected ConfirmationSession $confirmationSession,
        protected PasskeyService $passkeyService,
    ) {}

    public function confirmPassword(User $user, #[SensitiveParameter] string $password): void
    {
        $this->throttleService->hitAll($this->confirmationSession->limiters($user), 'password');

        if (! CurrentGuard::provider()->validateCredentials($user, ['password' => $password])) {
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

    /**
     * The first step of confirming with a passkey, for an application. Browsers use laravel/passkeys' confirm route.
     */
    public function passkeyOptions(User $user): PasskeyOptions
    {
        return $this->passkeyService->confirmationOptions($user);
    }

    /**
     * The second step, with the challenge from passkeyOptions(). A passkey counts as a second factor.
     *
     * @param  array<array-key, mixed>  $credential
     */
    public function confirmPasskey(User $user, #[SensitiveParameter] string $challenge, array $credential): void
    {
        $this->throttleService->hitAll($this->confirmationSession->limiters($user), 'credential');

        $this->passkeyService->confirm($user, $challenge, $credential);

        $this->twoFactorService->secondFactorProven($user);
        $this->confirmationSession->markConfirmed($user, ConfirmationMethod::Passkey);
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
