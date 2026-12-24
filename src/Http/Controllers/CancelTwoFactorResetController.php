<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Http\Controllers\Concerns\FindsUserByIdentifier;
use Haztakki\Auth\Http\Controllers\Concerns\RequiresValidSignature;
use Haztakki\Auth\Http\Requests\TwoFactorResetLinkRequest;
use Haztakki\Auth\Services\TwoFactorResetService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Support\Facades\Redirect;

class CancelTwoFactorResetController
{
    use FindsUserByIdentifier;
    use RequiresValidSignature;

    // Laravel keeps a controller on its route, so services taken here, rather than in
    // the constructor, are resolved again for each request instead of being reused.
    public function __invoke(TwoFactorResetLinkRequest $request, string $user, TwoFactorResetService $twoFactorResetService): RedirectResponse
    {
        $this->ensureValidSignature($request);

        $cancelled = $twoFactorResetService->cancelFromLink($this->findUser($user), $request->requestedAt());

        return Redirect::to(AuthConfiguration::route('password_request', [
            $cancelled ? 'two_factor_reset_cancelled' : 'two_factor_reset_cancel_failed' => 1,
        ]));
    }
}
