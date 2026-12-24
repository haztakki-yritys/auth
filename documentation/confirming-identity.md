# Confirming identity

- [Introduction](#introduction)
- [Protecting routes](#protecting-routes)
- [Building the confirmation page](#building-the-confirmation-page)
- [Requiring a second factor](#requiring-a-second-factor)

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

`isConfirmed($user)` tells you whether the person has confirmed recently, for pages that want to show a prompt rather than redirect. A confirmation only counts for the person who made it, and signing in forgets it.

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
