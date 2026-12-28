<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Contracts\SocialProvider;
use Haztakki\Auth\Enums\Feature;
use Haztakki\Auth\Enums\FirstFactor;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Events\SocialAccountLinked;
use Haztakki\Auth\Models\SocialAccount;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Social\SocialIdentity;
use Haztakki\Auth\Social\SocialProviderFactory;
use Haztakki\Auth\Support\Errors;
use Haztakki\Auth\Support\RequestDetails;
use Haztakki\Auth\Support\SignInRequest;
use Haztakki\Auth\Support\Strings;
use Illuminate\Auth\Events\Registered;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use LogicException;
use Symfony\Component\HttpFoundation\RedirectResponse;

class SocialSignInService
{
    public function __construct(
        protected SocialProviderFactory $socialProviderFactory,
        protected SignInService $signInService,
        protected ThrottleService $throttleService,
        protected RememberService $rememberService,
    ) {}

    public function redirect(string $provider, Request $request): RedirectResponse
    {
        Feature::SocialSignIn->ensureEnabled();

        return $this->socialProviderFactory->make($provider)->redirect($request);
    }

    public function attemptCallback(string $provider, bool|string|null $remember, Request $request): SignInResult
    {
        Feature::SocialSignIn->ensureEnabled();

        $remember = $this->rememberService->resolve($remember);

        $identity = $this->identity($provider, $request, fn (SocialProvider $socialProvider): SocialIdentity => $socialProvider->identityFromCallback($request));

        return $this->attempt($identity, $remember, $request);
    }

    public function attempt(SocialIdentity $identity, bool|string|null $remember, Request $request): SignInResult
    {
        Feature::SocialSignIn->ensureEnabled();

        $remember = $this->rememberService->resolve($remember);

        [$user, $isNew] = $this->owner($identity);

        SignInRequest::signInWith($identity->provider);

        if ($isNew) {
            $this->signInService->signInNewAccount($user, $remember, $request);

            return SignInResult::SignedIn;
        }

        return $this->signInService->beginSignIn($user, $remember, $request, $this->firstFactor($user, $identity));
    }

    /**
     * @internal
     *
     * @param  callable(SocialProvider): SocialIdentity  $read
     */
    public function identity(string $provider, Request $request, callable $read): SocialIdentity
    {
        $socialProvider = $this->socialProviderFactory->make($provider);

        $throttleKey = 'social|'.$provider.'|'.RequestDetails::throttleAddress($request->ip());

        $this->throttleService->hit('sign_in', $throttleKey, 'provider');

        $identity = $read($socialProvider);

        if ($identity->provider !== $provider) {
            throw new LogicException(sprintf('The [%s] provider gave an identity from [%s].', $provider, $identity->provider));
        }

        $this->throttleService->clear('sign_in', $throttleKey);

        return $identity;
    }

    /**
     * @internal
     *
     * @return array{0: User, 1: bool}
     */
    public function owner(SocialIdentity $identity): array
    {
        $account = $this->linkedAccount($identity);

        $user = $account?->user;

        if ($account instanceof SocialAccount && $user instanceof User) {
            $account->forceFill(['last_used_at' => Date::now()])->save();

            return [$user, false];
        }

        $email = Strings::filled($identity->email);

        if ($email === null) {
            throw Errors::on('provider', 'haztakki-auth::social.no_email', [
                'provider' => $this->socialProviderFactory->displayName($identity->provider),
            ]);
        }

        $existing = AuthConfig::userModel()::findByEmail($email);

        if ($existing instanceof User && $identity->emailVerified && $existing->hasVerifiedEmail() && AuthConfig::boolean('social.link_verified_emails')) {
            $this->createAccount($existing, $identity);

            return [$existing, false];
        }

        if ($existing instanceof User || AuthConfig::userModel()::emailIsInUse($email)) {
            throw Errors::on('provider', 'haztakki-auth::social.email_taken', [
                'provider' => $this->socialProviderFactory->displayName($identity->provider),
            ]);
        }

        if (! AuthConfig::boolean('social.registration')) {
            throw Errors::on('provider', 'haztakki-auth::social.not_linked', [
                'provider' => $this->socialProviderFactory->displayName($identity->provider),
            ]);
        }

        return [$this->register($identity, $email), true];
    }

    /**
     * @internal
     */
    public function firstFactor(User $user, SocialIdentity $identity): FirstFactor
    {
        $email = Strings::filled($identity->email);

        return $identity->emailVerified && $email !== null && AuthConfig::userModel()::normaliseEmail($email) === $user->email
            ? FirstFactor::SocialWithVerifiedEmail
            : FirstFactor::Social;
    }

    /**
     * @internal
     */
    public function linkedAccount(SocialIdentity $identity): ?SocialAccount
    {
        return AuthConfig::socialAccountModel()::query()
            ->where('provider', $identity->provider)
            ->where('provider_user_id', $identity->id)
            ->first();
    }

    /**
     * @internal
     */
    public function createAccount(User $user, SocialIdentity $identity): SocialAccount
    {
        $email = Strings::filled($identity->email);

        $account = $user->socialAccounts()->create([
            'provider' => $identity->provider,
            'provider_user_id' => $identity->id,
            'email' => $email === null ? null : AuthConfig::userModel()::normaliseEmail($email),
            'email_verified_at' => $identity->emailVerified && $email !== null ? Date::now() : null,
            'last_used_at' => Date::now(),
        ]);

        SocialAccountLinked::dispatch($user, $identity->provider);

        return $account;
    }

    protected function register(SocialIdentity $identity, string $email): User
    {
        return AuthConfig::userModel()::query()
            ->getConnection()
            ->transaction(function () use ($identity, $email): User {
                AuthConfig::userModel()::ensureEmailAvailable($email);

                $user = AuthConfig::userModel()::query()
                    ->create([
                        'name' => Strings::filled($identity->name) ?? Str::before($email, '@'),
                        'email' => $email,
                        'password' => null,
                    ]);

                if ($identity->emailVerified) {
                    $user->forceFill(['email_verified_at' => Date::now()])->save();
                }

                $this->createAccount($user, $identity);

                Event::dispatch(new Registered($user));

                return $user;
            });
    }
}
