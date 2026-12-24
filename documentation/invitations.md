# Invitations

- [Introduction](#introduction)
- [Inviting someone](#inviting-someone)
- [Inviting by SMS](#inviting-by-sms)
- [Accepting an invitation](#accepting-an-invitation)
- [Doing more when someone is invited](#doing-more-when-someone-is-invited)

## Introduction

Invitations are for accounts made for someone else, such as by an administrator or a teammate. The person gets a link, by email or SMS, to choose their password. Following it proves they have that mailbox or phone, so that address or number is marked as verified.

Requires the `invitations` [feature](configuration.md#features), which is on by default.

## Inviting someone

```php
use Haztakki\Auth\Rules\NotTakenByAnotherUser;
use Haztakki\Auth\Services\InvitationService;

public function store(Request $request, #[CurrentUser] User $inviter, InvitationService $invitationService): RedirectResponse
{
    $input = $request->validate([
        'name' => ['required', 'string', 'max:255'],
        'email' => ['required', 'string', 'email', 'max:255', NotTakenByAnotherUser::ignoringNobody(['email'])],
    ]);

    $invitationService->invite($input, invitedBy: $inviter);

    return Redirect::back()->with('status', 'Invitation sent.');
}
```

`invite()` throws a `ValidationException` if the address already has an account, but validating first gives a friendlier error. The account is created with a random password nobody knows, and the person is emailed a link that lasts seven days (`invitations.expiry_in_days`).

```php
$user->hasUnacceptedInvitation();
$invitationService->isExpired($user);
$invitationService->expiresAt($user);
$invitationService->resend($user);
```

`hasUnacceptedInvitation()` stays true until the person accepts, even after the link expires, so check `isExpired()` too when listing invitations. `expiresAt()` returns when the link expires.

`resend()` sends a new link valid for another seven days, and the old one stops working. It does nothing once the invitation has been accepted or revoked. Each person can be sent five invitations an hour (the `invitations` [limiter](rate-limiting.md)).

An invitation ends once it's accepted, or as soon as the person signs in or resets their password some other way, so an old link can't replace the password of an account that's in use. To end one yourself, call `$invitationService->revoke($user)`, which returns whether there was one.

## Inviting by SMS

With the `phone` [feature](configuration.md#features) on, an invitation can include a phone number, and be sent by SMS instead of email:

```php
use Haztakki\Auth\Enums\InvitationMethod;

$user = $invitationService->invite([
    'name' => $request->string('name')->toString(),
    'email' => $request->string('email')->toString(),
    'phone' => $request->string('phone')->toString(),
], invitedBy: $inviter, via: InvitationMethod::Sms);
```

The account still needs an email address. The number must be in international format, such as `+358401234567`, and not belong to another account. Validate it in your form with `new InternationalPhone` and `NotTakenByAnotherUser::ignoringNobody(['phone'])`.

Until the person accepts, the number is kept in `pending_phone`, so nobody can sign in with it. What accepting verifies depends on how the invitation was sent:

- **By email**, accepting verifies the email address only. The number stays pending until the person confirms it with a code from `$user->resendPhoneVerification()`, as when [changing a phone number](profile.md#phone-numbers).
- **By SMS**, accepting verifies the number, unless another account has verified it meanwhile. The email address isn't verified, so send Laravel's verification email if your application needs it.

To switch method, pass it when resending. The link sent before stops working:

```php
$invitationService->resend($user, InvitationMethod::Email);
```

## Accepting an invitation

The link opens your `invitation.accept` route. Protect it with Laravel's `signed` middleware, and post the form back to the same address:

```php
use App\Http\Controllers\Auth\AcceptInvitationController;

Route::middleware('signed')->group(function (): void {
    Route::get('/invitation/{user}', [AcceptInvitationController::class, 'show'])->name('invitation.accept');
    Route::post('/invitation/{user}', [AcceptInvitationController::class, 'store']);
});
```

```php
<?php

declare(strict_types=1);

namespace App\Http\Controllers\Auth;

use App\Models\User;
use Haztakki\Auth\Rules\DefaultPassword;
use Haztakki\Auth\Services\InvitationService;
use Haztakki\Auth\Services\SignInRedirectService;
use Illuminate\Contracts\View\View as ViewContract;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;
use Illuminate\Support\Facades\View;

final class AcceptInvitationController
{
    public function show(Request $request, User $user): ViewContract
    {
        return View::make('auth.accept-invitation', [
            'user' => $user,
            'action' => $request->fullUrl(),
        ]);
    }

    public function store(Request $request, User $user, InvitationService $invitationService, SignInRedirectService $signInRedirectService): RedirectResponse
    {
        $request->validate([
            'password' => ['required', 'string', 'confirmed', new DefaultPassword],
        ]);

        $invitationService->accept($user, $request->string('password')->toString(), $request->boolean('remember'), $request);

        return Redirect::to($signInRedirectService->home());
    }
}
```

`accept()` sets the password, verifies the address or phone the link was sent to, and signs the person in. Its third argument is a [remember me](remember-me.md) choice, as for every way of signing in. The request must be the one from the link, query string included, since the link names the invitation it was sent for. If the invitation has been used, replaced by a newer one, or revoked, or has expired, `accept()` throws a `ValidationException` on `password`. It does the same if the invited account already has two-factor authentication on.

## Doing more when someone is invited

Auth only makes the account. Anything else, such as adding the person to a team, is up to your application. `invite()` returns the new user, so do it straight after:

```php
$user = $invitationService->invite($input, invitedBy: $inviter);

$team->members()->attach($user);
```

Wrap both in `DB::transaction()` if one shouldn't happen without the other. To act once the person has set up their account, listen for the [`InvitationAccepted`](events.md#security-events) event.
