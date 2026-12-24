<?php

declare(strict_types=1);

namespace Haztakki\Auth\Testing;

use Haztakki\Auth\Contracts\SocialProvider;
use Haztakki\Auth\Exceptions\SocialSignInFailedException;
use Haztakki\Auth\Exceptions\UnsupportedSocialFlowException;
use Haztakki\Auth\Social\SocialIdentity;
use Haztakki\Auth\Social\SocialProviderFactory;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Symfony\Component\HttpFoundation\RedirectResponse;

class FakeSocialProvider implements SocialProvider
{
    public ?string $token = null;

    public ?string $nonce = null;

    protected ?SocialIdentity $identity = null;

    protected bool $redirects = true;

    protected bool $readsTokens = true;

    public function __construct(public string $key = 'fake', protected string $displayName = 'Fake') {}

    public static function register(string $key, ?string $name = null): self
    {
        $provider = new self($key, $name ?? ucfirst($key));

        App::make(SocialProviderFactory::class)->extend($key, fn (): self => $provider);

        return $provider;
    }

    public function signsInAs(string $id, ?string $email = null, bool $emailVerified = true, ?string $name = null, ?string $avatar = null): static
    {
        $this->identity = new SocialIdentity($this->key, $id, $email, $emailVerified, $name, $avatar);

        return $this;
    }

    public function fails(): static
    {
        $this->identity = null;

        return $this;
    }

    public function withoutRedirect(): static
    {
        $this->redirects = false;

        return $this;
    }

    public function withoutTokens(): static
    {
        $this->readsTokens = false;

        return $this;
    }

    public function name(): string
    {
        return $this->displayName;
    }

    public function redirect(Request $request): RedirectResponse
    {
        if (! $this->redirects) {
            throw UnsupportedSocialFlowException::redirect($this->key);
        }

        return new RedirectResponse('https://'.$this->key.'.example/authorize');
    }

    public function identityFromCallback(Request $request): SocialIdentity
    {
        if (! $this->redirects) {
            throw UnsupportedSocialFlowException::redirect($this->key);
        }

        return $this->identity ?? throw SocialSignInFailedException::for($this);
    }

    public function identityFromToken(string $token, ?string $nonce = null): SocialIdentity
    {
        if (! $this->readsTokens) {
            throw UnsupportedSocialFlowException::token($this->key);
        }

        $this->token = $token;

        $this->nonce = $nonce;

        return $this->identity ?? throw SocialSignInFailedException::for($this);
    }
}
