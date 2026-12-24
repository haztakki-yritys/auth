# Customising

- [Introduction](#introduction)
- [Language files](#language-files)
- [Extending classes](#extending-classes)

## Introduction

Most things can be changed in [the configuration](configuration.md), including models, tables, route names, emails, limits, and lifetimes.

## Language files

Every string Auth shows people, in emails, SMS messages, form errors, and JSON answers, lives in the package's own language files, under the `haztakki-auth` namespace. Each file is named for its subject, such as `emails.php`, `sms.php`, `sign_in.php`, or `two_factor.php`, and each key for what its string is for. Auth reads a string by its file and key, such as `haztakki-auth::emails.invitation.subject`.

The English is written in British English, in the `en_GB` files. It shows whether your application's locale and fallback locale are `en`, `en_GB`, or `en_US`, as the package's `en` and `en_US` files read the `en_GB` ones.

### Publishing the files

To translate the strings or change their English, publish the files:

```bash
php artisan vendor:publish --tag=haztakki-auth-lang
```

They're copied to `lang/vendor/haztakki-auth/{locale}/`. Laravel reads a published file over the package's own, key by key, so a published file needs only the keys you change. Delete the others from it to keep the package's wording for them as it changes.

### Changing the English

Change the strings in the published `en_GB` files. An application on `en` or `en_US` reads them too, as the published `en` and `en_US` files read the `en_GB` ones. To give `en_US` wording of its own, replace a published `en_US` file with only the keys that differ:

```php
<?php

declare(strict_types=1);

// lang/vendor/haztakki-auth/en_US/devices.php
return [
    'unknown' => 'Unrecognized device',
];
```

### Translating

Add a folder for the locale with the files and keys you translate, such as `lang/vendor/haztakki-auth/fi/emails.php`. A string you leave out comes from your `app.fallback_locale`:

```php
<?php

declare(strict_types=1);

// lang/vendor/haztakki-auth/fi/emails.php
return [
    'ignore' => 'Jos et pyytänyt tätä, voit jättää tämän viestin huomiotta.',
    'account_deletion_scheduled' => [
        'subject' => 'Tilisi poistetaan',
    ],
];
```

Keep each placeholder, such as `:provider` or `:code`, wherever your language puts it, as Auth fills it in by name. A string that changes with a number lists its forms separated by `|`, such as `'The link lasts :count day.|The link lasts :count days.'`, and Laravel picks the form your language's plural rules need.

Errors from Laravel's own validation rules and password broker, such as `validation.in` and `passwords.token`, come from your application's own language files, as they do anywhere else in it.

## Extending classes

For anything the configuration doesn't cover, nothing in the package is `final`. Extend any class and bind yours in a service provider:

```php
<?php

declare(strict_types=1);

namespace App\Providers;

use App\Auth\SignInService;
use Haztakki\Auth\Services\SignInService as BaseSignInService;
use Illuminate\Support\ServiceProvider;

final class AppServiceProvider extends ServiceProvider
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
