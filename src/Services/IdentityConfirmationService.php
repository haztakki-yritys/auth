<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Models\SocialAccount;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Social\SocialIdentity;
use Haztakki\Auth\Social\SocialProviderFactory;
use Haztakki\Auth\Support\CurrentGuard;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\PasskeyOptions;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Date;
use SensitiveParameter;

class IdentityConfirmationService
{
    public function __construct(
        protected ThrottleService $throttleService,
        protected TwoFactorService $twoFactorService,
        protected ConfirmationSessionService $confirmationSessionService,
        protected PasskeyService $passkeyService,
    ) {}

    public function confirmPassword(User $user, #[SensitiveParameter] string $password): void
    {
        $this->throttleService->hitAll($this->confirmationSessionService->limiters($user), 'password');

        if (! CurrentGuard::provider()->validateCredentials($user, ['password' => $password])) {
            throw Errors::on('password', 'haztakki-auth::identity_confirmation.password_incorrect');
        }

        $this->confirmationSessionService->markConfirmed($user, ConfirmationMethod::Password);
    }

    public function confirmTwoFactorCode(User $user, #[SensitiveParameter] string $code): void
    {
        $this->throttleService->hitAll($this->confirmationSessionService->limiters($user), 'code');

        if (! $this->twoFactorService->isEnabledFor($user) || ! $this->twoFactorService->verifyCodeOrRecoveryCode($user, $code)) {
            throw Errors::codeIncorrect();
        }

        $this->confirmationSessionService->markConfirmed($user, ConfirmationMethod::TwoFactor);
    }

    // Browsers confirm with laravel/passkeys' own route, so this is for applications.
    public function passkeyOptions(User $user): PasskeyOptions
    {
        return $this->passkeyService->confirmationOptions($user);
    }

    /**
     * @param  array<array-key, mixed>  $credential
     */
    public function confirmPasskey(User $user, #[SensitiveParameter] string $challenge, array $credential): void
    {
        $this->throttleService->hitAll($this->confirmationSessionService->limiters($user), 'credential');

        $this->passkeyService->confirm($user, $challenge, $credential);

        $this->twoFactorService->secondFactorProven($user);

        $this->confirmationSessionService->markConfirmed($user, ConfirmationMethod::Passkey);
    }

    public function confirmSocial(User $user, SocialIdentity $identity): void
    {
        Feature::SocialSignIn->ensureEnabled();

        $this->throttleService->hitAll($this->confirmationSessionService->limiters($user), 'provider');

        $account = App::make(SocialSignInService::class)->linkedAccount($identity);

        if (! $account instanceof SocialAccount || ! $account->isFor($user)) {
            throw Errors::on('provider', 'haztakki-auth::social.not_yours', [
                'provider' => App::make(SocialProviderFactory::class)->displayName($identity->provider),
            ]);
        }

        $account->forceFill(['last_used_at' => Date::now()])->save();

        $this->confirmationSessionService->markConfirmed($user, ConfirmationMethod::Social);
    }

    public function isConfirmed(User $user): bool
    {
        return $this->confirmationSessionService->isConfirmed($user);
    }

    public function isConfirmedWithSecondFactor(User $user, bool $allowsTrustedDevice = true): bool
    {
        return $this->confirmationSessionService->isConfirmedWithSecondFactor($user, $allowsTrustedDevice);
    }

    // Whether RequireSecondFactor asks this person for a second factor, rather than for a password. A trusted device
    // changes that only for someone with a password to give.
    public function needsSecondFactor(User $user, bool $allowsTrustedDevice = true): bool
    {
        return $this->twoFactorService->isEnabledFor($user)
            && ! ($allowsTrustedDevice && $user->hasPassword() && $this->confirmationSessionService->trustedDeviceCounts($user));
    }

    public function markConfirmed(User $user, ConfirmationMethod $method): void
    {
        $this->confirmationSessionService->markConfirmed($user, $method);
    }
}
