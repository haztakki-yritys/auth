# Emails

- [Introduction](#introduction)
- [Security emails](#security-emails)
- [Sign-in alerts](#sign-in-alerts)
- [Times in emails](#times-in-emails)
- [Customising emails](#customising-emails)

## Introduction

Auth emails people about security changes, and sends the codes and links its features need.

## Security emails

Auth sends these emails from the queue:

- email address and phone number changes, and cancelled changes,
- a notice to the replaced address when an account is reclaimed,
- password changes and resets,
- two-factor authentication turned on or off,
- passkeys added or removed,
- sign-ins from a new device or country,
- sign-in codes and new device check codes,
- invitations,
- account deletion scheduled or cancelled,
- [two-factor reset](two-factor-authentication.md#two-factor-reset) requests, and the link that finishes one.

Laravel's own verification and password reset emails are restyled to match. Set `mail.customise_verify_email` or `mail.customise_reset_password` to `false` to keep Laravel's.

Failed emails are retried up to three times, with delays set by `mail.retry_delays_in_seconds`.

Links in these emails are built from your `app.url`, so set `APP_URL` correctly.

## Sign-in alerts

Auth emails the person when someone signs in from a device or country the account hasn't used before. The email gives the time, IP address, device, and country. Requires the `sign_in_alerts` [feature](configuration.md#features).

Auth tells devices apart with a long-lived cookie. The devices an account has used before are its recognised devices. Choose which alerts to send in the `recognised_devices` configuration:

```php
'recognised_devices' => [
    'alert_on_new_device' => true,
    'alert_on_new_country' => true,
],
```

Auth finds the country with [countries.dev](https://countries.dev), which is sent the IP address of each sign-in. To stop this, set:

```dotenv
HAZTAKKI_AUTH_COUNTRY_LOOKUP_URL=null
```

Alerts then cover new devices only.

## Times in emails

Emails show times in `mail.timezone`, with the zone's abbreviation, such as "Wed 15 Jul 2026, 13:07 BST". It defaults to your application's time zone. If your application runs in UTC, set the time zone your users live in:

```dotenv
HAZTAKKI_AUTH_MAIL_TIMEZONE=Europe/London
```

## Customising emails

Publish the views to change the layout:

```bash
php artisan vendor:publish --tag=haztakki-auth-views
```

Or point `mail.views.html` and `mail.views.text` at views of your own.

Or replace any email with your own notification class in the `notifications` configuration. Extending the package's class keeps its constructor:

```php
<?php

namespace App\Notifications;

use Haztakki\Auth\Notifications\PasswordChanged as BasePasswordChanged;
use Illuminate\Notifications\Messages\MailMessage;

class PasswordChanged extends BasePasswordChanged
{
    public function toMail(object $notifiable): MailMessage
    {
        return (new MailMessage)
            ->subject('Your password was changed')
            ->line("If this wasn't you, reset your password now.")
            ->action('Reset password', route('password.request'));
    }
}
```

```php
'notifications' => [
    'password_changed' => App\Notifications\PasswordChanged::class,
    // ...
],
```

A class of your own that doesn't extend the package's must take the same constructor arguments, in this order, and keep them as public properties of the same names:

| Configuration key | Class | Constructor |
|---|---|---|
| `account_deletion_cancelled` | `AccountDeletionCancelled` | None |
| `account_deletion_scheduled` | `AccountDeletionScheduled` | `CarbonInterface $deletesAt` |
| `account_reclaimed` | `AccountReclaimed` | `string $email` |
| `confirm_email_change` | `ConfirmEmailChange` | `string $email, string $url` |
| `email_change_cancelled` | `EmailChangeCancelled` | `string $email` |
| `email_changed` | `EmailChanged` | `string $oldEmail, string $newEmail, ?string $reclaimUrl = null` |
| `invitation` | `Invitation` | `string $url` |
| `passkey_changed` | `PasskeyChanged` | `PasskeyChange $change, string $name` |
| `password_changed` | `PasswordChanged` | `SignOutReason $reason` |
| `phone_change_cancelled` | `PhoneChangeCancelled` | `string $phone` |
| `phone_changed` | `PhoneChanged` | `PhoneChange $change, string $phone` |
| `reset_password` | `QueuedResetPassword` | `string $token` |
| `sign_in_code` | `SignInCode` | `OneTimeCodePurpose $purpose, string $code` |
| `two_factor_changed` | `TwoFactorChanged` | `TwoFactorChange $change` |
| `two_factor_reset_ready` | `TwoFactorResetReady` | `CarbonInterface $lapsesAt, string $completeUrl` |
| `two_factor_reset_requested` | `TwoFactorResetRequested` | `CarbonInterface $availableAt, string $cancelUrl` |
| `unrecognised_sign_in` | `UnrecognisedSignIn` | `UnrecognisedSignInReason $reason, CarbonInterface $signedInAt, ?string $ip, ?string $userAgent, ?string $country` |

Enums are in `Haztakki\Auth\Enums`.

Each `$email` is a different address:

- For `ConfirmEmailChange`, it's the new address, which the email is sent to.
- For `EmailChangeCancelled`, it's the address that was waiting to be confirmed.
- For `AccountReclaimed`, it's the address now on the account. The email goes to the address it replaced.

`EmailChanged` is sent to both the old and the new address. `$reclaimUrl` is only set on the copy to the old address, and is `null` on the copy to the new one.
