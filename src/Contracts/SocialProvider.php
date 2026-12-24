<?php

declare(strict_types=1);

namespace Haztakki\Auth\Contracts;

use Haztakki\Auth\Social\SocialIdentity;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\RedirectResponse;

interface SocialProvider
{
    public function name(): string;

    public function redirect(Request $request): RedirectResponse;

    public function identityFromCallback(Request $request): SocialIdentity;

    public function identityFromToken(string $token, ?string $nonce = null): SocialIdentity;
}
