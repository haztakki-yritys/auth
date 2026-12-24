<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers;

use Haztakki\Auth\Http\Controllers\Concerns\RequiresValidSignature;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Services\AuthEmailService;
use Haztakki\Auth\Services\SignInRedirectService;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\Events\Verified;
use Illuminate\Container\Attributes\CurrentUser;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Redirect;

class VerifyEmailController
{
    use RequiresValidSignature;

    public function __construct(protected AuthEmailService $authEmailService) {}

    // Laravel keeps a controller on its route, so services taken here, rather than in
    // the constructor, are resolved again for each request instead of being reused.
    public function __invoke(Request $request, string $user, string $hash, #[CurrentUser] User $account, SignInRedirectService $signInRedirectService): RedirectResponse
    {
        $this->ensureValidSignature($request);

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
        return hash_equals($this->authEmailService->verificationHash($user), $hash);
    }
}
