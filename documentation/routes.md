# Routes

- [Introduction](#introduction)
- [Package controllers](#package-controllers)
- [Named routes your application needs](#named-routes-your-application-needs)
- [Messages after a redirect](#messages-after-a-redirect)
- [The home page](#the-home-page)

## Introduction

Auth registers no routes of its own. You define the routes and build the pages. Auth's emails and redirects find them by name, as set in the `routes` configuration.

## Package controllers

The package's controllers handle sign-out and the links in emails. `ShowReclaimAccount` is a page you write, described below:

```php
use App\Http\Controllers\Auth\ShowReclaimAccount;
use Haztakki\Auth\Http\Controllers\ConfirmEmailChangeController;
use Haztakki\Auth\Http\Controllers\ReclaimAccountController;
use Haztakki\Auth\Http\Controllers\SignOutController;
use Haztakki\Auth\Http\Controllers\VerifyEmailController;
use Illuminate\Support\Facades\Route;

Route::post('/logout', SignOutController::class)->name('logout');

Route::middleware(['auth', 'signed'])->group(function (): void {
    Route::get('/email/verify/{user}/{hash}', VerifyEmailController::class)->name('verification.verify');
    Route::get('/email/change/{user}', ConfirmEmailChangeController::class)->name('email.change.confirm');
});

Route::middleware('signed')->group(function (): void {
    Route::get('/account/reclaim/{user}', ShowReclaimAccount::class)->name('account.reclaim');
    Route::post('/account/reclaim/{user}', ReclaimAccountController::class);
});
```

With [invitations](invitations.md) or [two-factor reset](two-factor-authentication.md#two-factor-reset) on, add their routes too:

```php
use App\Http\Controllers\Auth\AcceptInvitationController;
use App\Http\Controllers\Auth\ShowCancelTwoFactorReset;
use App\Http\Controllers\Auth\ShowCompleteTwoFactorReset;
use Haztakki\Auth\Http\Controllers\CancelTwoFactorResetController;
use Haztakki\Auth\Http\Controllers\CompleteTwoFactorResetController;

Route::middleware('signed')->group(function (): void {
    Route::get('/invitation/{user}', [AcceptInvitationController::class, 'show'])->name('invitation.accept');
    Route::post('/invitation/{user}', [AcceptInvitationController::class, 'store']);

    Route::get('/two-factor/reset/{user}/cancel', ShowCancelTwoFactorReset::class)->name('two-factor.reset.cancel');
    Route::post('/two-factor/reset/{user}/cancel', CancelTwoFactorResetController::class);

    Route::get('/two-factor/reset/{user}/complete', ShowCompleteTwoFactorReset::class)->name('two-factor.reset.complete');
    Route::post('/two-factor/reset/{user}/complete', CompleteTwoFactorResetController::class);
});
```

You also need Laravel's `password.confirm` route, and with two-factor authentication and passkeys on, an `identity.confirm` page. See [Confirming identity](confirming-identity.md).

`ShowReclaimAccount` shows a button that posts to the same address, query string included:

```blade
<form method="POST" action="{{ Request::fullUrl() }}">
    @csrf
    <button type="submit">Reclaim my account</button>
</form>
```

Nothing changes when the link is only opened, so a mail scanner that follows it does no harm.

## Named routes your application needs

Auth's emails and redirects link to these named routes:

| Configuration key | Default name | Used for |
|---|---|---|
| `account_reclaim` | `account.reclaim` | The link that reclaims an account |
| `email_change_confirm` | `email.change.confirm` | The link that confirms an email change |
| `email_verify` | `verification.verify` | The link in the verification email |
| `identity_confirm` | `identity.confirm` | Where [`RequireSecondFactor`](confirming-identity.md#requiring-a-second-factor) sends someone with two-factor authentication |
| `invitation_accept` | `invitation.accept` | The link in an invitation |
| `login` | `login` | Signed-out redirects, after [remote sign-out](devices.md), and after a [two-factor reset](two-factor-authentication.md#two-factor-reset) |
| `password_confirm` | `password.confirm` | [Confirming identity](confirming-identity.md) with a password, before an email change, phone change, or two-factor setup |
| `password_request` | `password.request` | Links to your forgot password page, and after [reclaiming an account](profile.md#reclaiming-an-account) |
| `password_reset` | `password.reset` | The link in the reset email |
| `profile` | `profile.edit` | After an [email change](profile.md#email-changes) |
| `security` | `security.edit` | Links in security emails |
| `two_factor_reset_cancel` | `two-factor.reset.cancel` | The link that cancels a two-factor reset |
| `two_factor_reset_complete` | `two-factor.reset.complete` | The link that finishes a two-factor reset |

[Signing in with a provider](social-sign-in.md#signing-in-from-a-browser) needs a redirect route and a callback route of your own, which Auth never links to.

Rename any of them in the `routes` configuration:

```php
'routes' => [
    'login' => 'sign-in',
    // ...
],
```

## Messages after a redirect

Auth's controllers and middleware add a query parameter when they send someone to one of your pages, so the page can say what happened:

| Parameter | Lands on | Means |
|---|---|---|
| `?signed_out=` and a reason | `login` | This device was [signed out from elsewhere](devices.md#signing-devices-out) |
| `?note=` and a token | `login` | Comes with `signed_out` when whoever signed the device out left a note |
| `?email_changed=1` | `profile` | The new email address was confirmed |
| `?email_change_failed=1` | `profile` | The confirmation link no longer works, another account has the address, or a different account is signed in |
| `?account_reclaimed=1` | `password_request` | The account was [reclaimed](profile.md#reclaiming-an-account), so the person should choose a new password |
| `&two_factor_kept=1` | `password_request` | Two-factor was kept with new recovery codes, so show them once the person signs in |
| `&two_factor_removed=1` | `password_request` | The account had two-factor at the email change but not now, so ask the person to set it up again |
| `?account_reclaim_failed=1` | `login` | The link's address is no longer held for the account |
| `?two_factor_reset_cancelled=1` | `password_request` | A [two-factor reset](two-factor-authentication.md#two-factor-reset) was cancelled |
| `?two_factor_reset_cancel_failed=1` | `password_request` | The cancel link was for an older request, or the request had already ended, so nothing changed |
| `?two_factor_reset_completed=1` | `login` | Two-factor was turned off, so the person can sign in with just their password |
| `?two_factor_reset_complete_failed=1` | `login` | The link was for an older request, the request was cancelled or had ended, or the password was reset by email, so nothing changed |

For a sign-out, `SignOutReason` has a message to show, and `SignOutNoticeService` reads the note:

```php
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Services\SignOutNoticeService;
use Illuminate\Contracts\View\View as ViewContract;
use Illuminate\Support\Facades\View;

public function create(Request $request, SignOutNoticeService $signOutNoticeService): ViewContract
{
    return View::make('auth.login', [
        'signedOut' => SignOutReason::tryFrom($request->string('signed_out')->toString())?->message(),
        'note' => $request->filled('note') ? $signOutNoticeService->findNote($request->string('note')->toString()) : null,
    ]);
}
```

## The home page

People land on `home` after signing in, unless they were on their way to another page. Set it to a route name:

```php
'home' => 'dashboard',
```

When it depends on the person, set it to a class that implements `Haztakki\Auth\Contracts\RedirectAfterSignIn`:

```php
<?php

declare(strict_types=1);

namespace App\Auth;

use Haztakki\Auth\Contracts\RedirectAfterSignIn;
use Haztakki\Auth\Models\User;
use Illuminate\Support\Facades\URL;

final class TeamHome implements RedirectAfterSignIn
{
    public function url(User $user): string
    {
        return URL::route('teams.show', $user->currentTeam);
    }
}
```

```php
'home' => App\Auth\TeamHome::class,
```
