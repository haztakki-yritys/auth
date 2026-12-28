# Passwords

- [Introduction](#introduction)
- [Changing a password](#changing-a-password)
- [Sending a reset link](#sending-a-reset-link)
- [Resetting a password](#resetting-a-password)

## Introduction

Auth handles changing a password while signed in, and resetting a forgotten one by email.

## Changing a password

```php
use Haztakki\Auth\Rules\DefaultPassword;

public function update(Request $request, #[CurrentUser] User $user): RedirectResponse
{
    $request->validate([
        'current_password' => ['required', 'current_password'],
        'password' => ['required', 'string', 'confirmed', new DefaultPassword],
    ]);

    $user->changePassword($request->string('password')->toString());

    return Redirect::back()->with('status', 'Password changed.');
}
```

An account made by a [provider](social-sign-in.md#accounts-without-a-password) has no password, so `current_password` can never pass. When `hasPassword()` is `false`, offer to set one, and protect the page with a recent [identity confirmation](confirming-identity.md) instead.

Changing a password signs out every other device, and emails the person. With the `device_sessions` feature [off](devices.md#without-device-sessions), that needs Laravel's `AuthenticateSession` middleware.

A change sent before the account was [secured](devices.md#signing-devices-out), or before its password was changed by another request, saves nothing. It throws a `ValidationException` on `password`. The same goes for a new [passkey](passkeys.md) or [provider](social-sign-in.md), and a reset link is refused as if it had expired.

## Sending a reset link

```php
use Haztakki\Auth\Services\PasswordService;

public function store(Request $request, PasswordService $passwordService): RedirectResponse
{
    $request->validate(['email' => ['required', 'string', 'email']]);

    $passwordService->sendResetLink($request->string('email')->toString(), $request);

    return Redirect::back()->with('status', "If that address has an account, we've sent it a link.");
}
```

`sendResetLink()` behaves the same whether or not the address has an account, so show the same message either way.

The link points at your `password.reset` route. See [Routes](routes.md).

### Sending one for someone else

An administrator uses `sendResetLinkTo()`, which says what happened:

```php
$status = $passwordService->sendResetLinkTo($user);

$wasSent = $status === Password::RESET_LINK_SENT;
```

`Password::RESET_THROTTLED` means the person was sent a link moments ago, within the `throttle` of your password broker. `Password::INVALID_USER` means the account has no email address to send it to. The limit on visitors doesn't apply, so check who's asking first, and never show the status on a form anyone can use.

## Resetting a password

`reset()` takes the credentials, a [remember me](remember-me.md) choice, and the request, as for every way of signing in. It returns a [sign-in result](signing-in.md#handling-the-result):

```php
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Rules\DefaultPassword;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\SignInRedirectService;

public function store(Request $request, PasswordService $passwordService, SignInRedirectService $signInRedirectService): RedirectResponse
{
    $credentials = $request->validate([
        'token' => ['required', 'string'],
        'email' => ['required', 'string', 'email'],
        'password' => ['required', 'string', 'confirmed', new DefaultPassword],
        'password_confirmation' => ['required', 'string'],
    ]);

    $result = $passwordService->reset($credentials, $request->boolean('remember'), $request);

    return match ($result) {
        SignInResult::SignedIn => Redirect::to($signInRedirectService->home()),
        SignInResult::TwoFactorRequired => Redirect::route('two-factor.challenge'),
        SignInResult::DeviceVerificationRequired => Redirect::route('login.device'),
    };
}
```

`reset()` saves the new password, signs out every other device, and emails the person. Accounts with two-factor authentication still get [the challenge](signing-in.md#the-two-factor-challenge). A reset skips the [new device check](signing-in.md#new-device-checks). An invalid or expired token throws a `ValidationException`.

A reset doesn't remove passkeys, the phone number, or two-factor authentication, unless the email address had never been verified. To secure an account someone else has used, call [`secureAccount()`](devices.md#signing-someone-out-as-an-administrator) instead.

`SignInRedirectService::home()` returns your [home page](routes.md#the-home-page), or the sign-in page for guests.
