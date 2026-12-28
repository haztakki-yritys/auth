# Signing in

- [Introduction](#introduction)
- [With a password](#with-a-password)
    - [Handling the result](#handling-the-result)
- [With an SMS code](#with-an-sms-code)
- [With an emailed code](#with-an-emailed-code)
- [The two-factor challenge](#the-two-factor-challenge)
- [New device checks](#new-device-checks)
- [Signing someone in yourself](#signing-someone-in-yourself)
- [Signing out](#signing-out)

## Introduction

Signing in goes through `Haztakki\Auth\Services\SignInService`. Every attempt:

- is [rate limited](rate-limiting.md),
- takes the same time whether or not the account exists,
- throws a `ValidationException` when the credentials are wrong,
- sends a [sign-in alert](emails.md#sign-in-alerts) when it comes from a new device or country, with the `sign_in_alerts` feature on.

Each takes a `$remember` argument too. See [Remember me](remember-me.md).

## With a password

```php
<?php

declare(strict_types=1);

namespace App\Http\Controllers\Auth;

use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Services\SignInRedirectService;
use Haztakki\Auth\Services\SignInService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;

final class SignInController
{
    public function store(Request $request, SignInService $signInService, SignInRedirectService $signInRedirectService): RedirectResponse
    {
        $credentials = $request->validate([
            'email' => ['required', 'string', 'email'],
            'password' => ['required', 'string'],
        ]);

        $result = $signInService->attemptPassword(
            $credentials['email'],
            $credentials['password'],
            $request->boolean('remember'),
            $request,
        );

        return match ($result) {
            SignInResult::SignedIn => Redirect::to($signInRedirectService->destination()),
            SignInResult::TwoFactorRequired => Redirect::route('two-factor.challenge'),
            SignInResult::DeviceVerificationRequired => Redirect::route('login.device'),
        };
    }
}
```

### Handling the result

Every way of signing in returns a `SignInResult`. Handle it with the same `match`:

| Result | What to do |
|---|---|
| `SignedIn` | Send the person on, with `SignInRedirectService::destination()` |
| `TwoFactorRequired` | Ask for a [two-factor code](#the-two-factor-challenge) |
| `DeviceVerificationRequired` | Ask for the [new device check](#new-device-checks) code sent to the person's email address |

`destination()` returns the page the person was trying to reach, or your [home page](routes.md#the-home-page). It only ever returns addresses in your application. `home()` returns the home page itself, or the sign-in page for guests, for when there's no page to go back to, such as after registering.

## With an SMS code

Requires the `phone` [feature](configuration.md#features), which is on by default.

```php
use Haztakki\Auth\Rules\InternationalPhone;

public function send(Request $request, SignInService $signInService): RedirectResponse
{
    $request->validate(['phone' => ['required', new InternationalPhone]]);

    $signInService->sendPhoneCode($request->string('phone')->toString());

    return Redirect::back()->with('status', "If that number has an account, we've sent it a code by SMS.");
}

public function verify(Request $request, SignInService $signInService, SignInRedirectService $signInRedirectService): RedirectResponse
{
    $request->validate([
        'phone' => ['required', new InternationalPhone],
        'code' => ['required', 'string'],
    ]);

    $result = $signInService->attemptPhoneCode(
        $request->string('phone')->toString(),
        $request->string('code')->toString(),
        $request->boolean('remember'),
        $request,
    );

    return match ($result) {
        SignInResult::SignedIn => Redirect::to($signInRedirectService->destination()),
        SignInResult::TwoFactorRequired => Redirect::route('two-factor.challenge'),
        SignInResult::DeviceVerificationRequired => Redirect::route('login.device'),
    };
}
```

`sendPhoneCode()` behaves the same whether or not the number has an account, so it never reveals which numbers do.

Accounts with two-factor authentication still get the [two-factor challenge](#the-two-factor-challenge).

## With an emailed code

Signing in with an emailed code needs no password. It requires the `email_sign_in` [feature](configuration.md#features), which is on by default.

```php
public function send(Request $request, SignInService $signInService): RedirectResponse
{
    $request->validate(['email' => ['required', 'string', 'email']]);

    $signInService->sendEmailCode($request->string('email')->toString());

    return Redirect::back()->with('status', "If that address has an account, we've emailed it a code.");
}

public function verify(Request $request, SignInService $signInService, SignInRedirectService $signInRedirectService): RedirectResponse
{
    $request->validate([
        'email' => ['required', 'string', 'email'],
        'code' => ['required', 'string'],
    ]);

    $result = $signInService->attemptEmailCode(
        $request->string('email')->toString(),
        $request->string('code')->toString(),
        $request->boolean('remember'),
        $request,
    );

    return match ($result) {
        SignInResult::SignedIn => Redirect::to($signInRedirectService->destination()),
        SignInResult::TwoFactorRequired => Redirect::route('two-factor.challenge'),
        SignInResult::DeviceVerificationRequired => Redirect::route('login.device'),
    };
}
```

`sendEmailCode()` behaves the same whether or not the address has an account, so it never reveals which addresses do. Codes only go to verified addresses.

An emailed code proves the person has the mailbox, so it skips the [new device check](#new-device-checks). Accounts with two-factor authentication still get the two-factor challenge.

For SMS and emailed codes alike, asking for another code within `one_time_codes.resend_wait_in_seconds` throws a `CodeRecentlySentException`. It's a `ValidationException`, so your form shows it like any other error, and a request answered with JSON gets a `429` with a `Retry-After` header, as for a [rate limit](rate-limiting.md#answering-applications).

## The two-factor challenge

When an attempt returns `TwoFactorRequired`, nobody is signed in yet. Ask for a two-factor code or a recovery code, and complete the challenge with it:

```php
public function store(Request $request, SignInService $signInService, SignInRedirectService $signInRedirectService): RedirectResponse
{
    $request->validate(['code' => ['required', 'string']]);

    $signInService->completeTwoFactorChallenge(
        $request->string('code')->toString(),
        $request,
        trustDevice: $request->boolean('trust_device'),
    );

    return Redirect::to($signInRedirectService->destination());
}
```

`completeTwoFactorChallenge()` checks the code itself. A wrong code, or a challenge that has expired, throws a `ValidationException`. So does a password changed in another request since the first step, such as by a reset, even while the code is being checked. The challenge lasts `sign_in.challenge_expiry_in_minutes` (10 by default). The [remember me](remember-me.md) choice from the first step carries through.

`trustDevice` lets the person skip codes on this device for a while. See [Trusted devices](two-factor-authentication.md#trusted-devices).

`twoFactorChallengedUser()` returns the person waiting at the two-factor challenge, or `null` once it has expired, which is useful for showing their name. `challengeFirstFactor()` returns the `FirstFactor` they used to get there, and `TwoFactorResetService::canRequest()` whether to offer a [two-factor reset](two-factor-authentication.md#two-factor-reset).

`clearChallenge()` abandons whichever challenge is waiting.

## New device checks

With the `new_device_verification` [feature](configuration.md#features) on, signing in from a device the account hasn't used before returns `DeviceVerificationRequired`, and the person must enter a code sent to their email address. An account without an address signs in without one. Ask for the code, then finish:

```php
public function store(Request $request, SignInService $signInService, SignInRedirectService $signInRedirectService): RedirectResponse
{
    $request->validate(['code' => ['required', 'string']]);

    $signInService->completeDeviceVerification($request->string('code')->toString(), $request);

    return Redirect::to($signInRedirectService->destination());
}
```

A wrong or expired code throws a `ValidationException`.

`resendDeviceVerification()` sends another code. Once the sign-in has expired, it throws a `ValidationException` instead. `deviceChallengedUser()` returns the person waiting.

Accounts with two-factor authentication get the two-factor challenge instead. Signing in with an emailed code, or by resetting the password, skips the check.

Applications get the same check, and keep a device key so each install is only checked once. See [Applications and API tokens](api-clients.md#signing-an-application-in).

## Signing someone in yourself

When your application checks the first factor itself, such as with a magic link of its own, hand the person to `beginSignIn()`. It starts a challenge when one is needed, like every other way of signing in:

```php
$result = $signInService->beginSignIn($user, $request->boolean('remember'), $request);
```

Pass a `Haztakki\Auth\Enums\FirstFactor` last to say what your application checked (`Custom` by default). `FirstFactor::EmailLink` skips the [new device check](#new-device-checks). Only `FirstFactor::Password` allows a [two-factor reset](two-factor-authentication.md#two-factor-reset), so pass it only if your application checked the password.

`signInWithoutChallenge()` signs the person in straight away, skipping two-factor and new device checks. Use it only when the person has just proved more than a password would, such as by creating their account.

## Signing out

```php
$signInService->signOut();
```

Or use the package's `SignOutController`, as shown in [Routes](routes.md). As with Laravel's own sign-out, this also ends remember me on the person's other devices. `signOutThisDevice()` signs out only the device making the request.
