<?php

declare(strict_types=1);

namespace Haztakki\Auth\Guards;

use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\TokenAuthenticator;
use Haztakki\Auth\Support\CurrentDevice;
use Illuminate\Auth\GuardHelpers;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Http\Request;

/**
 * The "haztakki-token" authentication driver: an application's token, and its DPoP proof when the token is bound.
 */
class TokenGuard implements Guard
{
    use GuardHelpers;

    public const string DRIVER = 'haztakki-token';

    protected bool $checked = false;

    protected bool $fromToken = false;

    public function __construct(
        protected string $name,
        UserProvider $provider,
        protected Request $request,
        protected TokenAuthenticator $tokenAuthenticator,
    ) {
        $this->provider = $provider;
    }

    public function user(): ?Authenticatable
    {
        if ($this->user !== null || $this->checked) {
            return $this->user;
        }

        $this->checked = true;

        $device = $this->tokenAuthenticator->authenticate($this->request);

        if (! $device instanceof DeviceSession) {
            return null;
        }

        $user = $this->provider->retrieveById($device->user_id);

        // A guard whose provider holds another model must not sign in whoever has the same key there.
        // The device is only attached once a guard has let the token in, so a guard that refused
        // it can't take away the device another guard attached, which RequireAbility reads.
        if (! $user instanceof User || ! $device->user instanceof User || ! $user->is($device->user)) {
            return null;
        }

        CurrentDevice::useToken($device, $this->request);

        $this->fromToken = true;

        return $this->user = $user;
    }

    /**
     * Tokens can't be checked with credentials. An application signs in through SignInService::forClient().
     *
     * @param  array<string, mixed>  $credentials
     */
    public function validate(array $credentials = []): bool
    {
        return false;
    }

    public function name(): string
    {
        return $this->name;
    }

    /**
     * The device the user was authenticated by, for this request.
     */
    public function device(): ?DeviceSession
    {
        return $this->user() !== null ? CurrentDevice::token($this->request) : null;
    }

    /**
     * Forgets the user after its token was revoked, without reading the token again in this request.
     */
    public function signedOut(): static
    {
        $this->user = null;
        $this->checked = true;
        $this->fromToken = false;

        return $this;
    }

    /**
     * Forgets the user, so the next call reads the token again.
     */
    public function forgetUser(): static
    {
        $this->user = null;
        $this->checked = false;
        $this->fromToken = false;

        return $this;
    }

    public function setRequest(Request $request): static
    {
        if ($request !== $this->request) {
            $this->request = $request;
            $this->checked = false;

            // A user read from the last request's token goes with it. One set by hand, as in tests, stays.
            if ($this->fromToken) {
                $this->user = null;
                $this->fromToken = false;
            }
        }

        return $this;
    }
}
