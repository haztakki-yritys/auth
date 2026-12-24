# Registration

- [Introduction](#introduction)
- [Registering a user](#registering-a-user)

## Introduction

`Haztakki\Auth\Services\RegistrationService` creates an account, signs the person in, and sends the verification email.

## Registering a user

```php
<?php

declare(strict_types=1);

namespace App\Http\Controllers\Auth;

use Haztakki\Auth\Rules\DefaultPassword;
use Haztakki\Auth\Rules\NotTakenByAnotherUser;
use Haztakki\Auth\Services\RegistrationService;
use Haztakki\Auth\Services\SignInRedirectService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;

final class RegisterController
{
    public function store(Request $request, RegistrationService $registrationService, SignInRedirectService $signInRedirectService): RedirectResponse
    {
        $input = $request->validate([
            'name' => ['required', 'string', 'max:255'],
            'email' => ['required', 'string', 'email', 'max:255', new NotTakenByAnotherUser(['email'])],
            'password' => ['required', 'string', 'confirmed', new DefaultPassword],
        ]);

        $registrationService->register($input, $request->boolean('remember'), $request);

        return Redirect::to($signInRedirectService->home());
    }
}
```

`register()` takes `name`, `email`, and `password`, a [remember me](remember-me.md) choice, and the request, in the same order as the [sign-in](signing-in.md) methods. It:

- creates the user and fires Laravel's `Registered` event in one transaction, so a listener that fails rolls the account back,
- signs the new user in, and records their device without a sign-in alert,
- sends the verification email, through Laravel's own `Registered` listener.

`SignInRedirectService::home()` returns your [home page](routes.md#the-home-page), or the sign-in page for guests. See [Validation rules](validation.md) for `NotTakenByAnotherUser` and `DefaultPassword`.
