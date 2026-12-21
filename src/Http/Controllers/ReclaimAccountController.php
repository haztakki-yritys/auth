<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\ReclaimResult;
use Haztakki\Auth\Http\Controllers\Concerns\FindsUserByIdentifier;
use Haztakki\Auth\Http\Controllers\Concerns\RequiresValidSignature;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Services\SignInRedirectService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;

class ReclaimAccountController
{
    use FindsUserByIdentifier;
    use RequiresValidSignature;

    public function __invoke(Request $request, string $user, ProfileService $profileService, SignInService $signInService, SignInRedirectService $signInRedirectService): RedirectResponse
    {
        $this->ensureValidSignature($request);

        $account = $this->findUser($user);
        $result = $profileService->reclaimAccount($account, $request->string('email')->toString());

        if ($result === ReclaimResult::AlreadyReclaimed) {
            return Redirect::to($signInRedirectService->home());
        }

        if (! $result->reclaimed()) {
            return Redirect::to(AuthConfig::route('login', [
                'account_reclaim_failed' => 1,
            ]));
        }

        if ($account->is(CurrentGuard::user())) {
            $signInService->signOut();
        }

        return Redirect::to(AuthConfig::route('password_request', array_filter([
            'account_reclaimed' => 1,
            'two_factor_kept' => $result === ReclaimResult::ReclaimedTwoFactorKept ? 1 : null,
            'two_factor_removed' => $result === ReclaimResult::ReclaimedTwoFactorRemoved ? 1 : null,
        ])));
    }
}
