# Customising

- [Introduction](#introduction)
- [Extending classes](#extending-classes)

## Introduction

Most things can be changed in [the configuration](configuration.md), including models, tables, route names, emails, limits, and lifetimes.

## Extending classes

For anything the configuration doesn't cover, nothing in the package is `final`. Extend any class and bind yours in a service provider:

```php
<?php

namespace App\Providers;

use App\Auth\SignInService;
use Haztakki\Auth\Services\SignInService as BaseSignInService;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->bind(BaseSignInService::class, SignInService::class);
    }
}
```

The methods on the user, such as `changePassword()` and `signOutDevice()`, go through the same services, so a class you bind changes them too.

| To change | Extend or implement |
|---|---|
| How models are named in links and routes | `Haztakki\Auth\Contracts\Identifier`, see [Identifiers](identifiers.md#writing-your-own-identifier) |
| Where people go after signing in | `Haztakki\Auth\Contracts\RedirectAfterSignIn`, see [Routes](routes.md#the-home-page) |
| How SMS messages are sent | `Haztakki\Auth\Contracts\SmsTransport`, see [SMS](sms.md) |
| A security email | Its notification class, see [Emails](emails.md#customising-emails) |
| The response after a passkey sign-in | `Haztakki\Auth\Http\Responses\PasskeyLoginResponse` |
| The response after a passkey confirmation | `Haztakki\Auth\Http\Responses\PasskeyConfirmationResponse` |
| A model | Its class, see [Models and tables](configuration.md#models-and-tables) |
