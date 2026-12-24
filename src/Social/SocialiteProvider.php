<?php

declare(strict_types=1);

namespace Haztakki\Auth\Social;

use Exception;
use GuzzleHttp\Exception\GuzzleException;
use Haztakki\Auth\Contracts\SocialProvider;
use Haztakki\Auth\Exceptions\SocialSignInFailedException;
use Haztakki\Auth\Exceptions\UnsupportedSocialFlowException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Str;
use Laravel\Socialite\Contracts\Factory;
use Laravel\Socialite\Contracts\Provider;
use Laravel\Socialite\Contracts\User;
use Laravel\Socialite\Two\AbstractProvider;
use Laravel\Socialite\Two\InvalidStateException;
use LogicException;
use Symfony\Component\HttpFoundation\RedirectResponse;

class SocialiteProvider implements SocialProvider
{
    /**
     * @param  list<string>  $scopes
     */
    public function __construct(
        protected string $key,
        protected ?string $driver = null,
        protected ?string $displayName = null,
        protected array $scopes = [],
        protected bool $stateless = false,
        protected bool $verifiesEmails = false,
    ) {
        if (! interface_exists(Factory::class)) {
            throw new LogicException('SocialiteProvider needs laravel/socialite. Install it with "composer require laravel/socialite".');
        }
    }

    public function name(): string
    {
        return $this->displayName ?? Str::headline($this->key);
    }

    public function redirect(Request $request): RedirectResponse
    {
        return $this->provider()->redirect();
    }

    public function identityFromCallback(Request $request): SocialIdentity
    {
        try {
            return $this->identity($this->provider()->user());
        } catch (InvalidStateException|GuzzleException) {
            throw SocialSignInFailedException::for($this);
        } catch (Exception $exception) {
            throw $this->failed($exception);
        }
    }

    public function identityFromToken(string $token, ?string $nonce = null): SocialIdentity
    {
        $provider = $this->provider();

        // An access token carries no nonce, so one sent must never be
        // ignored quietly. A provider of ID tokens overrides this.
        if (! $provider instanceof AbstractProvider || $nonce !== null) {
            throw UnsupportedSocialFlowException::token($this->key);
        }

        try {
            return $this->identity($provider->userFromToken($token));
        } catch (GuzzleException) {
            throw SocialSignInFailedException::for($this);
        } catch (Exception $exception) {
            throw $this->failed($exception);
        }
    }

    // Drivers throw their own errors for a token they refuse, such as an expired
    // ID token, so the person sees the usual message and it is still reported.
    protected function failed(Exception $exception): SocialSignInFailedException
    {
        Exceptions::report($exception);

        return SocialSignInFailedException::for($this);
    }

    protected function identity(User $user): SocialIdentity
    {
        return new SocialIdentity(
            provider: $this->key,
            id: (string) $user->getId(),
            email: $user->getEmail(),
            emailVerified: $user->getEmail() !== null && $this->emailVerified($user),
            name: $user->getName(),
            avatar: $user->getAvatar(),
        );
    }

    // Socialite has no verified flag, but OpenID Connect
    // providers send email_verified, Apple as a string.
    protected function emailVerified(User $user): bool
    {
        $raw = method_exists($user, 'getRaw') ? $user->getRaw() : [];

        return $this->verifiesEmails || in_array($raw['email_verified'] ?? null, [true, 'true'], true);
    }

    protected function provider(): Provider
    {
        $provider = App::make(Factory::class)->driver($this->driver ?? $this->key);

        if ($provider instanceof AbstractProvider) {
            if ($this->scopes !== []) {
                $provider->scopes($this->scopes);
            }

            if ($this->stateless) {
                $provider->stateless();
            }
        }

        return $provider;
    }
}
