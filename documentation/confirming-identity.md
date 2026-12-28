# Confirming identity

- [Introduction](#introduction)
- [Protecting routes](#protecting-routes)
- [Building the confirmation page](#building-the-confirmation-page)
- [Requiring a second factor](#requiring-a-second-factor)
- [Requiring two-factor authentication](#requiring-two-factor-authentication)
- [Counting a trusted device](#counting-a-trusted-device)
- [When signing in counts](#when-signing-in-counts)

## Introduction

Before something sensitive, such as deleting the account or turning off two-factor authentication, ask the person to prove who they are again. Laravel's `password.confirm` middleware only knows about passwords. Auth lets a person confirm with whatever they have:

- their password,
- a two-factor code or a recovery code,
- a passkey,
- a [provider](social-sign-in.md#confirming-its-them-with-a-provider) on their account.

In an [application](api-clients.md), the confirmation is kept on the application's token, so it counts for that application only and never for the person's other devices. `RequireSecondFactor` answers an application with a `423` and `"code": "identity_confirmation_required"`, whatever it asked for.

## Protecting routes

Use Laravel's own middleware:

```php
Route::middleware(['auth', 'password.confirm'])->group(function (): void {
    Route::delete('/account', DeleteAccountController::class);
});
```

Someone who hasn't confirmed recently is sent to your `password.confirm` route. That page is yours to build, and it should confirm through `IdentityConfirmationService` rather than Laravel's own password check, so the method is recorded and the confirmation is logged. A confirmation lasts for Laravel's `auth.password_timeout` seconds (three hours by default).

## Building the confirmation page

On your `password.confirm` page, offer whichever methods the person has, then confirm with `IdentityConfirmationService`, such as with `confirmPassword()`:

```php
<?php

declare(strict_types=1);

namespace App\Http\Controllers\Auth;

use App\Models\User;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Illuminate\Container\Attributes\CurrentUser;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;

final class ConfirmIdentityController
{
    public function store(Request $request, #[CurrentUser] User $user, IdentityConfirmationService $identityConfirmationService): RedirectResponse
    {
        if ($request->filled('code')) {
            $identityConfirmationService->confirmTwoFactorCode($user, $request->string('code')->toString());
        } else {
            $identityConfirmationService->confirmPassword($user, $request->string('password')->toString());
        }

        return Redirect::intended();
    }
}
```

A wrong password or code throws a `ValidationException`, and attempts are [rate limited](rate-limiting.md).

For passkeys, use laravel/passkeys' `/passkeys/confirm` route with its JavaScript. Auth records those confirmations too. An application confirms with a passkey through `passkeyOptions()` and `confirmPasskey()`, as [Applications and API tokens](api-clients.md#confirming-its-them-with-a-passkey) shows.

`isConfirmed($user)` tells you whether the person has confirmed recently, for pages that want to show a prompt rather than redirect. A confirmation only counts for the person who made it, and signing in forgets it, unless an application's [sign-in counts as one](#when-signing-in-counts).

Each confirmation fires `IdentityConfirmed`, with the `method` used, and is [logged](security-log.md).

If your application proves who the person is some other way, mark the session confirmed yourself:

```php
use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Services\IdentityConfirmationService;

public function store(#[CurrentUser] User $user, IdentityConfirmationService $identityConfirmationService): RedirectResponse
{
    // Check the person some other way…

    $identityConfirmationService->markConfirmed($user, ConfirmationMethod::Custom);

    return Redirect::intended();
}
```

## Requiring a second factor

A password isn't enough for turning off two-factor authentication, seeing its recovery codes, or adding or removing a passkey, since two-factor is there for when someone else has the password. Put those routes behind `RequireSecondFactor` instead:

```php
use Haztakki\Auth\Http\Middleware\RequireSecondFactor;

Route::middleware(['auth', RequireSecondFactor::class])->group(function (): void {
    Route::delete('/two-factor', [TwoFactorController::class, 'destroy']);
});
```

Someone with two-factor on who hasn't confirmed with a two-factor code, a recovery code, or a passkey is sent to your `identity.confirm` route (`routes.identity_confirm`). That page should offer only those, since a password sends them straight back. Someone without two-factor is sent to `password.confirm`. A JSON request gets a 423 instead.

Auth puts laravel/passkeys' management routes behind `RequireSecondFactor`, unless you've set `management_middleware` in laravel/passkeys' configuration.

`IdentityConfirmationService::isConfirmedWithSecondFactor($user)` tells you the same thing. Only confirmations with a two-factor code, a recovery code, or a passkey count. Confirmations made before signing in, or before impersonation started, don't.

`needsSecondFactor($user)` tells you which of the two pages `RequireSecondFactor` sends the person to. It's true for the second factor, and false for the password.

## Requiring two-factor authentication

`RequireSecondFactor` asks someone without two-factor on for their password only. For pages that nobody should reach on a password alone, such as an administration area, require two-factor to be on:

```php
Route::middleware(['auth', RequireSecondFactor::using(requiresTwoFactor: true)])->group(function (): void {
    Route::get('/admin', AdminController::class);
});
```

Someone without it is sent to your `routes.security` page to turn it on, and a JSON request or an application gets a `403` with `"code": "two_factor_needed"`. A passkey doesn't replace it, as anyone with the password could add one to an account without two-factor. Keep the page where they turn it on outside these routes. With the `two_factor` feature off, nobody gets in.

## Counting a trusted device

A [trusted device](two-factor-authentication.md#trusted-devices) skips the code when signing in, but `RequireSecondFactor` still asks for one. To let the device stand in for the code there too, turn on `trusted_devices.counts_as_second_factor`, which is off by default:

```php
'trusted_devices' => [
    'counts_as_second_factor' => true,
],
```

The person still confirms, but with their password or anything else they have, so `RequireSecondFactor` sends them to `password.confirm`. An account without a password is still asked for its second factor. It ends whenever the device stops being trusted, and never counts while impersonating. After a password reset by email it doesn't count either, until the person uses a two-factor code, a recovery code, or a passkey again, as someone holding the device may have its inbox open too.

A route can refuse it, whatever the setting:

```php
Route::middleware(['auth', RequireSecondFactor::using(allowsTrustedDevice: false)])->group(function (): void {
    Route::delete('/two-factor', [TwoFactorController::class, 'destroy']);
});
```

Both options can be used together. In your own code, pass `allowsTrustedDevice: false` to `isConfirmedWithSecondFactor()` or `needsSecondFactor()`.

An application's token remembers whether the device was trusted when it signed in. One that signed in before you added the columns for this asks for a code until it signs in again.

> [!WARNING]
> With this on, someone with the password and the trusted device can turn off two-factor authentication or make new recovery codes without a code. Refuse it on routes where that matters. `TwoFactorService` follows the setting too, so the route is where to refuse it.

## When signing in counts

An application that signs in with a two-factor code is asked for another on the first page that needs a second factor. As a code works once, the person has to wait for the next. To count the sign-in itself, turn on `sign_in.counts_as_confirmation`, which is off by default:

```php
'sign_in' => [
    'counts_as_confirmation' => true,
],
```

| Signed in with | Counts as |
|---|---|
| A two-factor code or a recovery code | `ConfirmationMethod::TwoFactor` |
| A passkey | `ConfirmationMethod::Passkey` |
| Anything else, including a [trusted device](two-factor-authentication.md#trusted-devices) that skipped the code | Nothing |

It counts for the token that sign-in made, for as long as any other confirmation. `IdentityConfirmed` isn't fired, as the sign-in is logged already. A browser's sign-in never counts.

> [!WARNING]
> It counts for everything that asks for a confirmation. Until it runs out, whoever holds the unlocked device can turn off two-factor authentication or add a passkey without being asked again.
