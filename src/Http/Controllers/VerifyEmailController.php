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
 * The signature is checked here too, so a route left without the "signed"
 * middleware is still safe.
 */
class VerifyEmailController
{
    public function __invoke(Request $request, string $sqid, string $hash, #[CurrentUser] User $user, SignInRedirectService $signInRedirectService): RedirectResponse
    {
        if (! $request->hasValidSignature()) {
            throw new InvalidSignatureException;
        }

        $this->ensureLinkBelongsTo($user, $sqid, $hash);

        if (! $user->hasVerifiedEmail()) {
            $user->markEmailAsVerified();

            Event::dispatch(new Verified($user));
        }

        return Redirect::to($signInRedirectService->home());
    }

    protected function ensureLinkBelongsTo(User $user, string $sqid, string $hash): void
    {
        if (! $this->matchesUser($user, $sqid) || ! $this->matchesEmail($user, $hash)) {
            throw new AuthorizationException;
        }
    }

    protected function matchesUser(User $user, string $sqid): bool
    {
        return hash_equals((string) $user->sqid, $sqid);
    }

    protected function matchesEmail(User $user, string $hash): bool
    {
        return hash_equals(sha1($user->getEmailForVerification()), $hash);
    }
}
