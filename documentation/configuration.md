# Configuration

- [Introduction](#introduction)
- [Features](#features)
- [Guard](#guard)
- [Models and tables](#models-and-tables)
- [Home page](#home-page)
- [Environment variables](#environment-variables)
- [All options](#all-options)

## Introduction

Auth's configuration lives in `config/haztakki-auth.php`. Publish it with:

```bash
php artisan vendor:publish --tag=haztakki-auth-config
```

Each option is commented in the file. This page covers the ones most applications change. Settings with a unit say so in their name, such as `expiry_in_minutes`.

## Features

Email and password sign-in, registration, password resets, and email changes are always on. Everything else can be switched on or off:

```php
'features' => [
    'passkeys' => true,
    'two_factor' => true,
    'phone' => true,
    'device_sessions' => true,
    'api_tokens' => true,
    'sign_in_alerts' => true,
    'security_log' => true,
    'email_verification' => true,
    'email_sign_in' => true,
    'invitations' => true,
    'account_deletion' => true,
    'two_factor_reset' => false,
    'trusted_devices' => false,
    'new_device_verification' => false,
    'impersonation' => false,
    'social_sign_in' => false,
],
```

`two_factor_reset`, `trusted_devices`, `new_device_verification`, `impersonation`, and `social_sign_in` change how signing in works for everyone, or give administrators more power, so they're off until you switch them on.

A switched-off feature registers no listeners or emails, and with `passkeys` off, laravel/passkeys registers no routes. Calling one of its actions, such as `trust()` or `sendEmailCode()`, throws a `Haztakki\Auth\Exceptions\FeatureDisabledException`.

Checks such as `isTrusted()` return `false`, so you don't need to guard them.

The feature's tables and columns are still migrated, so you can switch it on later.

To hide a page or button for a feature that's off, ask the `Feature` enum:

```php
use Haztakki\Auth\Enums\Feature;

if (Feature::Passkeys->isEnabled()) {
    // ...
}
```

> [!WARNING]
> Switching `two_factor` off signs people in without a code, even if they had set it up.

## Guard

People sign in on your application's default guard unless you set `guard`. Set it when the default guard is for someone else, such as a game whose default `player` guard is for its players, while its staff sign in on `web`:

```php
'guard' => 'web',

'password_broker' => 'users',
```

The guard must be a session guard. Signing in and out, device sessions, identity confirmation, sign-in alerts, the security log, and laravel/passkeys' routes all use it. A request whose route chose a token guard, such as `auth:token`, still uses the token. Routes for someone signed in on another guard pass through Auth's middleware untouched.

When `guard` isn't the default guard, both guards share one session, so signing out never empties it. Signing out on this device forgets only Auth's part of the session and gives it a new ID and CSRF token, so a player stays signed in. Signing out another device, or deleting the account, takes Auth's part out of that device's stored session and keeps the rest. A device signed out from elsewhere is sent to the login page, with the reason, only from routes that authenticate on `guard`, such as with `auth:web` or a middleware group holding it, and from the login page itself, where Laravel may have sent it first. A player's request carries on. If a player's request comes first, it signs the device out and the reason isn't shown. A device's sign-out notice lasts at least the session lifetime, however short `sign_out_notices.expiry_in_minutes` is, as it's what signs the device out when its session gets a new ID during the sign-out, however many times that happens. When `guard` is the default guard, or is null, signing out empties the session and signing out another device deletes its session.

laravel/passkeys always signs people in on `guard` when it's set, and when it's null, on the default guard, or on a `passkeys.guard` you set yourself.

`password_broker` is the broker that sends and checks reset links. When it's null and `guard` is set, Auth uses a broker whose provider is the guard's, preferring the default broker, and throws a `LogicException` if `config/auth.php` has none. With neither set, it uses the default broker.

## Models and tables

The user model is taken from the configured [guard](#guard)'s auth provider, or else from the `users` provider, unless you set `models.user`. It must extend `Haztakki\Auth\Models\User`.

Every other model can be swapped for a subclass, and every table can be renamed:

```php
'models' => [
    'user' => null,
    'device_session' => App\Models\DeviceSession::class,
    // ...
],

'tables' => [
    'device_sessions' => 'auth_device_sessions',
    // ...
],
```

## Home page

`home` is where people go after signing in, unless they were on their way to another page. It's the name of a route, `profile.edit` by default. See [Routes](routes.md#the-home-page) for sending each person somewhere different.

## Environment variables

Only secrets and per-deployment values come from the environment. Set everything else in the configuration file.

| Variable | What it is | Default |
|---|---|---|
| `HAZTAKKI_AUTH_MAIL_TIMEZONE` | The time zone [emails](emails.md#times-in-emails) show times in, such as `Europe/London`. | `app.timezone` |
| `HAZTAKKI_AUTH_SMS_SENDER` | Who [SMS messages](sms.md) come from, as a name of up to 11 characters or a number you own. | `app.name` |
| `HAZTAKKI_AUTH_SMS_46ELKS_API_USERNAME` | Your 46elks API username, for sending [SMS messages](sms.md). | None |
| `HAZTAKKI_AUTH_SMS_46ELKS_API_PASSWORD` | Your 46elks API password. | None |
| `HAZTAKKI_AUTH_TOKEN_KEY` | The key for [application tokens](api-clients.md#the-token-key), made with `haztakki:auth:token-key`. Required for applications to sign in. Never the same as `APP_KEY`. | None |
| `HAZTAKKI_AUTH_PREVIOUS_TOKEN_KEYS` | Token keys being [replaced](api-clients.md#the-token-key), comma-separated. | None |
| `HAZTAKKI_AUTH_PASSKEY_ANDROID_FINGERPRINTS` | Your Android application's signing certificate fingerprints, comma-separated, as `assetlinks.json` lists them, so its [passkeys](api-clients.md#android) are accepted. | None |
| `HAZTAKKI_AUTH_GUARD` | The [guard](#guard) people sign in on. | `auth.defaults.guard` |
| `HAZTAKKI_AUTH_PASSWORD_BROKER` | The password broker for reset links. | One for the guard's provider, or `auth.defaults.passwords` |
| `HAZTAKKI_AUTH_COUNTRY_LOOKUP_URL` | The service that finds the country of an IP address, for [sign-in alerts](emails.md#sign-in-alerts). | `https://countries.dev` |

## All options

| Option | Covered in |
|---|---|
| `features` | [Features](#features) |
| `models`, `tables`, `morph_map` | [Models and tables](#models-and-tables) |
| `identifier` | [Identifiers](identifiers.md) |
| `routes`, `home` | [Routes](routes.md) |
| `passkeys` | [Passkeys](passkeys.md) |
| `social` | [Signing in with a provider](social-sign-in.md) |
| `notifications`, `mail` | [Emails](emails.md) |
| `email_verification`, `email_changes` | [Profile](profile.md) |
| `sign_in` | [Signing in](signing-in.md) |
| `remember` | [Remember me](remember-me.md) |
| `security_log` | [Security log](security-log.md) |
| `impersonation` | [Impersonation](impersonation.md#impersonating-in-an-application) |
| `invitations` | [Invitations](invitations.md) |
| `account_deletion` | [Account deletion](account-deletion.md) |
| `two_factor_reset` | [Two-factor reset](two-factor-authentication.md#two-factor-reset) |
| `throttle` | [Rate limiting](rate-limiting.md) |
| `two_factor` | [Two-factor authentication](two-factor-authentication.md) |
| `trusted_devices` | [Trusted devices](two-factor-authentication.md#trusted-devices) |
| `tokens` | [Applications and API tokens](api-clients.md#configuration) |
| `phone`, `one_time_codes`, `sms` | [SMS](sms.md) |
| `device_sessions`, `sign_out_notices`, `broadcasting` | [Devices](devices.md) |
| `recognised_devices`, `countries` | [Emails](emails.md#sign-in-alerts) |
