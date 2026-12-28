# Emails

- [Introduction](#introduction)
- [Security emails](#security-emails)
- [Sign-in alerts](#sign-in-alerts)
- [Languages](#languages)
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

Auth emails the person when someone signs in from a device or country the account hasn't used before. The email gives the time, IP address, device, and country, and the [provider](social-sign-in.md) when one was used. Requires the `sign_in_alerts` [feature](configuration.md#features).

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

## Languages

An email is written in the recipient's language when your user model implements Laravel's `HasLocalePreference`, or in the locale given to the notification with `locale()`. Otherwise it's written in the queue worker's `app.locale`, never in the language of the request that sent it.

Three emails go to an address that isn't the account's own, which are the link to a new address, the notice to an old one, and the notice after an account is reclaimed. They're written in the account's language too, or without one, in the language of the request, as the person made it. One that an [administrator](profile.md#changes-by-an-administrator) starts is in `app.locale` instead.

Every line comes from the package's [language files](customising.md#language-files), most of them from `emails.php`, under keys named for the email, such as `haztakki-auth::emails.invitation.subject`. To send emails in another language, or to change their English, publish the files and add or change the strings there.

## Times in emails

Emails write times and dates in their own language, in the order and with the month names that language uses, such as "Thursday, 24 December 2026 14:30 GMT" in British English and "24. joulukuuta 2026 16.30 EET" in Finnish. Carbon writes them, so any language it knows works, and one it doesn't know falls back to English. Carbon writes `en` as American English, "Thursday, December 24, 2026 2:30 PM GMT", so use the `en_GB` locale for British English.

Times are shown in `mail.timezone`, with the zone's abbreviation. It defaults to your application's time zone. If your application runs in UTC, set the time zone your users live in:

```dotenv
HAZTAKKI_AUTH_MAIL_TIMEZONE=Europe/London
```

To show each person times in their own zone, implement `Haztakki\Auth\Contracts\HasTimezonePreference` on your user model. Its `preferredTimezone()` returns a zone PHP knows, such as `Europe/London`, or `null` to use `mail.timezone`:

```php
use Haztakki\Auth\Contracts\HasTimezonePreference;

final class User extends Authenticatable implements HasTimezonePreference
{
    public function preferredTimezone(): ?string
    {
        return $this->timezone;
    }
}
```

A zone PHP doesn't know is passed over for `mail.timezone`, so the email is still sent. The same zone is used when a form error gives a time, such as how long a [two-factor reset](two-factor-authentication.md#two-factor-reset) still has to wait.

To change the formats, set `mail.time_format` and `mail.date_format` to formats for [Carbon's `isoFormat()`](https://carbon.nesbot.com/docs/). They default to `LLLL z` and `LL`, where `LLLL` and `LL` are a time and a date as each language writes them, and `z` is the zone's abbreviation.

## Customising emails

To change an email's words, change its strings in the [language files](customising.md#language-files). Publish the views to change the layout:

```bash
php artisan vendor:publish --tag=haztakki-auth-views
```

Or point `mail.views.html` and `mail.views.text` at views of your own.

Or replace any email with your own notification class in the `notifications` configuration. Extending the package's class keeps its constructor:

```php
<?php

declare(strict_types=1);

namespace App\Notifications;

use Haztakki\Auth\Notifications\PasswordChanged as BasePasswordChanged;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\URL;

final class PasswordChanged extends BasePasswordChanged
{
    public function toMail(object $notifiable): MailMessage
    {
        return (new MailMessage)
            ->subject(Lang::get('haztakki-auth::emails.password_changed.subjects.changed'))
            ->line(Lang::get('haztakki-auth::emails.reset_password_prompt.warning'))
            ->action(Lang::get('haztakki-auth::emails.reset_password_prompt.action'), URL::route('password.request'));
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
| `email_changed` | `EmailChanged` | `?string $oldEmail, string $newEmail, ?string $reclaimUrl = null` |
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
| `unrecognised_sign_in` | `UnrecognisedSignIn` | `UnrecognisedSignInReason $reason, CarbonInterface $signedInAt, ?string $ip, ?string $userAgent, ?string $country, ?string $provider = null` |

Enums are in `Haztakki\Auth\Enums`.

Each `$email` is a different address:

- For `ConfirmEmailChange`, it's the new address, which the email is sent to.
- For `EmailChangeCancelled`, it's the address that was waiting to be confirmed.
- For `AccountReclaimed`, it's the address now on the account. The email goes to the address it replaced.

`EmailChanged` is sent to both the old and the new address. `$reclaimUrl` is only set on the copy to the old address, and is `null` on the copy to the new one. An account that had no address only gets the copy to the new one, and `$oldEmail` is `null`.
