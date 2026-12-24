# Auth

Auth is an authentication back end for Laravel that works with any front end.

## Features

Features with a key can be switched on or off under `features` in the configuration.

| Feature | Key | Default |
|---|---|---|
| [Signing in](documentation/signing-in.md) with a password | | Always on |
| [Registration](documentation/registration.md) and [passwords](documentation/passwords.md) | | Always on |
| [Email changes](documentation/profile.md#email-changes) | | Always on |
| [Email verification](documentation/profile.md#email-verification) | `email_verification` | On |
| [Two-factor authentication](documentation/two-factor-authentication.md) | `two_factor` | On |
| [Two-factor reset](documentation/two-factor-authentication.md#two-factor-reset) | `two_factor_reset` | Off |
| [Trusted devices](documentation/two-factor-authentication.md#trusted-devices) | `trusted_devices` | Off |
| [Passkeys](documentation/passkeys.md) | `passkeys` | On |
| [Phone numbers and SMS sign-in codes](documentation/sms.md) | `phone` | On |
| [Emailed sign-in codes](documentation/signing-in.md#with-an-emailed-code) | `email_sign_in` | On |
| [Signing in with a provider](documentation/social-sign-in.md), such as Apple or Google | `social_sign_in` | Off |
| [New device checks](documentation/signing-in.md#new-device-checks) | `new_device_verification` | Off |
| [Devices and remote sign-out](documentation/devices.md) | `device_sessions` | On |
| [Applications and API tokens](documentation/api-clients.md), bound to the device with DPoP | `api_tokens` | On |
| [Sign-in alerts](documentation/emails.md#sign-in-alerts) | `sign_in_alerts` | On |
| [Security log](documentation/security-log.md) | `security_log` | On |
| [Invitations](documentation/invitations.md) | `invitations` | On |
| [Account deletion](documentation/account-deletion.md) | `account_deletion` | On |
| [Impersonation](documentation/impersonation.md) | `impersonation` | Off |

## Requirements

Auth needs PHP 8.5 with the `intl` and `openssl` extensions, and Laravel 13.

## Installation

```bash
composer require haztakki-yritys/auth
```

Make your `User` model extend the package's `User` model:

```php
<?php

declare(strict_types=1);

namespace App\Models;

use Haztakki\Auth\Models\User as Authenticatable;

final class User extends Authenticatable
{
}
```

Add a `ulid` column to your `users` table, as [Identifiers](documentation/identifiers.md#your-users-table) shows, or choose another identifier. Then publish the configuration and migrations, and migrate:

```bash
php artisan vendor:publish --tag=haztakki-auth-config
php artisan vendor:publish --tag=haztakki-auth-migrations
php artisan migrate
```

See [Installation](documentation/installation.md) for the next steps.

## Documentation

The full documentation is in [`documentation`](documentation/README.md). To work on Auth itself, see [Contributing](documentation/contributing.md).

## Security

If you discover a security vulnerability, please email [security@haztakki.solutions](mailto:security@haztakki.solutions) instead of opening an issue. See [SECURITY.md](SECURITY.md).

## Licence

The MIT License (MIT). Please see the [licence file](LICENSE.md) for more information.
