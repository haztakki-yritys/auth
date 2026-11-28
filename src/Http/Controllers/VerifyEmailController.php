<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers;

use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\SignInRedirectService;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\Events\Verified;
use Illuminate\Container\Attributes\CurrentUser;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Exceptions\InvalidSignatureException;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Redirect;

/**
 * The route takes the user's identifier as {user} and the email hash as
 * {hash}. The signature is checked here too, so a route left without
 * the "signed" middleware is still safe.
 */
class VerifyEmailController
{
    public function __invoke(Request $request, string $user, string $hash, #[CurrentUser] User $account, SignInRedirectService $signInRedirectService): RedirectResponse
    {
        if (! $request->hasValidSignature()) {
            throw new InvalidSignatureException;
        }

        $this->ensureLinkBelongsTo($account, $user, $hash);

        if (! $account->hasVerifiedEmail()) {
            $account->markEmailAsVerified();

            Event::dispatch(new Verified($account));
        }

        return Redirect::to($signInRedirectService->home());
    }

    protected function ensureLinkBelongsTo(User $user, string $identifier, string $hash): void
    {
        if (! $this->matchesUser($user, $identifier) || ! $this->matchesEmail($user, $hash)) {
            throw new AuthorizationException;
        }
    }

    protected function matchesUser(User $user, string $identifier): bool
    {
        return hash_equals($user->identifier(), $identifier);
    }

    protected function matchesEmail(User $user, string $hash): bool
    {
        return hash_equals(sha1($user->getEmailForVerification()), $hash);
    }
}
