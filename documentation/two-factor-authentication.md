# Two-factor authentication

- [Introduction](#introduction)
- [Setting it up](#setting-it-up)
- [Recovery codes](#recovery-codes)
- [Turning it off](#turning-it-off)
- [Trusted devices](#trusted-devices)
- [Two-factor reset](#two-factor-reset)
- [Configuration](#configuration)

## Introduction

Two-factor authentication asks for a code from an authenticator app after the password. This documentation calls that a two-factor code. Requires the `two_factor` [feature](configuration.md#features). For signing in with a code, see [the two-factor challenge](signing-in.md#the-two-factor-challenge).

## Setting it up

Setting up takes two steps, so a person can't lock themselves out with an application that was never set up.

Put the setup routes behind Laravel's `password.confirm` middleware, so someone who finds a signed-in device can't set up two-factor without the password. Setting it up needs a recent identity confirmation of any kind, and `enableTwoFactor()` throws a `ValidationException` on `code` without one.

Put the recovery code routes behind `RequireSecondFactor`, since a password isn't enough to see them once two-factor is on:

```php
use Haztakki\Auth\Http\Middleware\RequireSecondFactor;

Route::middleware(['auth', 'password.confirm'])->group(function (): void {
    Route::post('/two-factor', [TwoFactorController::class, 'store']);
    Route::get('/two-factor/confirm', [TwoFactorController::class, 'show'])->name('two-factor.confirm');
    Route::post('/two-factor/confirm', [TwoFactorController::class, 'confirm']);
});

Route::middleware(['auth', RequireSecondFactor::class])->group(function (): void {
    Route::get('/two-factor/recovery-codes', [TwoFactorController::class, 'codes'])->name('two-factor.recovery-codes');
    Route::post('/two-factor/recovery-codes', [TwoFactorController::class, 'regenerate']);
});
```

First, create a secret and show the QR code:

```php
use Illuminate\Contracts\View\View as ViewContract;
use Illuminate\Support\Facades\Redirect;
use Illuminate\Support\Facades\View;

public function store(#[CurrentUser] User $user): RedirectResponse
{
    $user->enableTwoFactor();

    return Redirect::route('two-factor.confirm');
}

public function show(#[CurrentUser] User $user): ViewContract
{
    return View::make('auth.two-factor-confirm', [
        'qrCode' => $user->twoFactorQrCodeSvg(),
    ]);
}
```

Then confirm it with a two-factor code:

```php
public function confirm(Request $request, #[CurrentUser] User $user): RedirectResponse
{
    $request->validate(['code' => ['required', 'string']]);

    $user->confirmTwoFactor($request->string('code')->toString());

    return Redirect::route('two-factor.recovery-codes');
}
```

Two-factor authentication isn't on until `confirmTwoFactor()` gets a valid code. A wrong code throws a `ValidationException`. Once it's on, the person gets an email, and the code they entered counts as confirming with a second factor, so the recovery codes page opens straight away. Until then, codes from the new secret don't count anywhere else, such as for [confirming identity](confirming-identity.md).

`enableTwoFactor()` keeps an unconfirmed secret if there is one, so reloading the page doesn't change the QR code. Calling it from another session replaces the unconfirmed secret, since the secret only works from the session that created it. An [application](api-clients.md) has no session, so its setup is kept with its token instead, and lasts as long as a session would (`session.lifetime`). Only the application that started a setup can finish it. Pass `force: true` to start again with a new secret. Once two-factor is on, `enableTwoFactor()` throws a `LogicException`, so call `disableTwoFactor()` first.

To draw your own QR code, use `twoFactorQrCodeUrl()` for the `otpauth://` address, or `twoFactorSecret()` for the secret on its own. `twoFactorQrCodeSvg()`, `twoFactorQrCodeUrl()`, and `twoFactorSecret()` only work during setup, from the session or application that started it. Once two-factor is on, the secret is never shown again.

## Recovery codes

```php
$codes = $user->twoFactorRecoveryCodes();

$user->regenerateTwoFactorRecoveryCodes();
```

Recovery codes only exist once two-factor is confirmed. Each works once, in place of a two-factor code. Seeing the codes, and making new ones, need a recent [identity confirmation with a second factor](confirming-identity.md#requiring-a-second-factor). Without one, both throw a `ValidationException` on `code`.

To check a code yourself, `verifyTwoFactorCode($code)` and `verifyTwoFactorRecoveryCode($code)` return whether it's right, and `TwoFactorService::verifyCodeOrRecoveryCode($user, $code)` accepts either. They return `false` until two-factor authentication is confirmed, count towards the two-factor limits, and cancel a pending [reset](#two-factor-reset).

## Turning it off

```php
$user->hasTwoFactorEnabled();

$user->disableTwoFactor();
```

Turning it off needs a recent [identity confirmation with a second factor](confirming-identity.md#requiring-a-second-factor), such as a two-factor code, a recovery code, or a passkey. Put the route behind `RequireSecondFactor`. Without one, `disableTwoFactor()` throws a `ValidationException` on `code`. Someone who has lost their application uses a recovery code, or a [two-factor reset](#two-factor-reset).

For support staff, `TwoFactorService::forceDisable($user)` turns it off without a confirmation, and still emails the person and logs it. Check that whoever calls it is allowed to.

## Trusted devices

With the `trusted_devices` [feature](configuration.md#features) on, a person can choose not to be asked for a code on a device for 30 days (`trusted_devices.trust_duration_in_days`). Pass their choice when completing the challenge:

```php
$signInService->completeTwoFactorChallenge($request->string('code')->toString(), $request, trustDevice: $request->boolean('trust_device'));
```

With the feature off, `trustDevice` is ignored. `TrustedDeviceService::isTrusted($user, $request)` says whether the device in use is trusted, in a browser or an application.

A trusted device only skips the code when signing in. To have it count when you ask for a second factor later, see [Counting a trusted device](confirming-identity.md#counting-a-trusted-device).

Other devices stop being trusted when the password changes, two-factor authentication is turned on again, or devices are signed out. The device in use stays trusted. An application gets a new trust key for that, as [Keeping a trust key](api-clients.md#keeping-a-trust-key) shows. Turning two-factor authentication off forgets every device, including the one in use. To ask every device for a code again:

```php
$user->forgetTrustedDevices();
```

## Two-factor reset

Someone who has lost both their authenticator app and their recovery codes can turn two-factor off by email, after a wait. It requires the `two_factor_reset` [feature](configuration.md#features).

It's off by default. It takes the password, the inbox, and the wait together, so it's only as strong as the person's email account. Switch it on only if your support team can help people who miss the emails.

A reset is only offered to someone who reached the [two-factor challenge](signing-in.md#the-two-factor-challenge) with their password. Signing in with a code sent by email or SMS, or by resetting the password, isn't enough.

```php
<?php

declare(strict_types=1);

namespace App\Http\Controllers\Auth;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Services\TwoFactorResetService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Support\Facades\Redirect;

final class TwoFactorResetController
{
    public function store(TwoFactorResetService $twoFactorResetService): RedirectResponse
    {
        $availableAt = $twoFactorResetService->request();

        $when = $availableAt->setTimezone(AuthConfig::mailTimezone())->toDayDateTimeString();

        return Redirect::back()->with('status', "You can turn off two-factor authentication after {$when}.");
    }

    public function update(TwoFactorResetService $twoFactorResetService): RedirectResponse
    {
        $twoFactorResetService->sendCompletionLink();

        return Redirect::back()->with('status', 'Check your email for a link to turn off two-factor authentication.');
    }
}
```

1. `request()` emails the account's address straight away, with a link to cancel.
2. After `two_factor_reset.wait_in_hours`, 72 by default, the person signs in with their password again, and `sendCompletionLink()` emails the account's address a link that turns two-factor off. Asking early throws a `ValidationException` saying when they can.
3. The link works until the request lapses, `two_factor_reset.completion_window_in_hours` after the wait, 24 by default. It turns two-factor off and sends the person to your sign-in page, where they sign in with just their password. [New device checks](signing-in.md#new-device-checks) still apply.

The password alone never turns two-factor off, so someone who has only stolen it can't finish a reset, however long the owner takes to notice. Someone who has only the inbox can't start one, since a password reset by email blocks it.

Using a two-factor code or passkey, changing the password, or turning two-factor off or on cancels the request, and any link sent for it stops working. After a password reset, a new request can't be made until the person uses a two-factor code, recovery code, or passkey again. `TwoFactorResetService::canRequest()` tells you whether to offer it.

For a page that shows where a request stands, `isPending($user)` says whether there's one, `availableAt($user)` when it can be finished, and `lapsesAt($user)` when it stops counting. `cancel($user)` cancels it and returns whether there was one.

The emailed links open your `two-factor.reset.cancel` and `two-factor.reset.complete` [routes](routes.md#named-routes-your-application-needs), pages with a button that posts to the package's `CancelTwoFactorResetController` or `CompleteTwoFactorResetController`. Each acts only on the request it was sent for.

- Cancelling sends the person to your forgot password page with `?two_factor_reset_cancelled=1`, or `?two_factor_reset_cancel_failed=1` when there was nothing to cancel.
- Finishing sends them to your sign-in page with `?two_factor_reset_completed=1`, or `?two_factor_reset_complete_failed=1` when nothing changed.

### From an application

An [application](api-clients.md) has no session, so it passes the challenge its password sign-in returned, and its `Client`:

```php
use Haztakki\Auth\Services\TwoFactorResetService;
use Haztakki\Auth\Support\Client;
use Illuminate\Http\Request;

Route::post('/api/two-factor-resets', function (Request $request, TwoFactorResetService $twoFactorResetService): array {
    $request->validate([...Client::rules(), 'challenge' => ['required', 'string']]);

    return ['available_at' => $twoFactorResetService->requestForClient($request->input('challenge'), Client::fromRequest($request))];
});
```

- `requestForClient($challenge, $client)` and `sendCompletionLinkForClient($challenge, $client)` do what `request()` and `sendCompletionLink()` do. `canRequestForClient($challenge, $client)` tells you whether to offer it.
- The challenge must be one waiting for a two-factor code, from a sign-in that started with the password, and the request must be signed by the same DPoP key. A challenge that has ended throws a `ValidationException` on `code`, and another key a `DpopException`.
- Asking doesn't use the challenge up, so the application can still finish signing in with a code, which cancels the request.
- After the wait, the person signs in with their password again, and the new challenge sends the completion link. The emailed links open the same routes, which an Android application can claim as [App Links](https://developer.android.com/training/app-links).

## Configuration

The `two_factor` configuration sets:

- `issuer`, the name authenticator apps show, which defaults to `app.name`,
- `recovery_code_count` and `recovery_code_length`,
- `qr_code`, its `size_in_pixels` and colours,
- `cache_prefix`, where used codes are kept so none works twice.

`trusted_devices` sets `trust_duration_in_days` and the `cookie` name, and `two_factor_reset` sets the wait and window above.
