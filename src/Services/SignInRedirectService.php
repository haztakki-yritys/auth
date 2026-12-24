<?php

declare(strict_types=1);

namespace Haztakki\Auth\Services;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Contracts\RedirectAfterSignIn;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Str;

class SignInRedirectService
{
    public function __construct(protected RedirectAfterSignIn $home) {}

    public function home(): string
    {
        $user = CurrentGuard::user();

        if (! $user instanceof User) {
            return AuthConfiguration::route('login');
        }

        return $this->home->url($user);
    }

    public function destination(): string
    {
        $intended = Session::pull('url.intended');

        if (is_string($intended) && $this->isInternal($intended)) {
            return $intended;
        }

        return $this->home();
    }

    protected function isInternal(string $url): bool
    {
        $parts = parse_url($url);

        if (! is_array($parts) || $this->hasCredentials($parts)) {
            return false;
        }

        return $this->isWebScheme($parts['scheme'] ?? null) && $this->isApplicationHost($parts['host'] ?? null);
    }

    protected function applicationHost(): ?string
    {
        $host = parse_url(Config::string('app.url'), PHP_URL_HOST);

        return is_string($host) ? $host : null;
    }

    /**
     * @param  array<string, int|string>  $parts
     */
    protected function hasCredentials(array $parts): bool
    {
        return isset($parts['user']) || isset($parts['pass']);
    }

    protected function isWebScheme(?string $scheme): bool
    {
        return is_string($scheme) && in_array(Str::lower($scheme), [
            'http',
            'https',
        ], true);
    }

    protected function isApplicationHost(?string $host): bool
    {
        $applicationHost = $this->applicationHost();

        return is_string($host) && is_string($applicationHost) && Str::lower($host) === Str::lower($applicationHost);
    }
}
