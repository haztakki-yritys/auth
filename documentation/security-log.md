# Security log

- [Introduction](#introduction)
- [Reading the log](#reading-the-log)
- [What's recorded](#whats-recorded)
- [Recording your own entries](#recording-your-own-entries)
- [Pruning](#pruning)

## Introduction

Auth records every sign-in, failed attempt and security change, so a person can look back at what happened to their account, and support can answer "did I sign in from Estonia?". The log is data only, and how you show it is up to you.

Requires the `security_log` [feature](configuration.md#features), which is on by default.

## Reading the log

```php
$entries = $request->user()->securityEvents()->limit(50)->get();
```

`securityEvents()` returns entries newest first. Each is a `Haztakki\Auth\Models\SecurityEvent` with:

- `type`, such as `signed_in` or `password_changed`,
- `ip_address` and `user_agent`, from the request that caused it,
- `details`, an array of extra facts, such as which device was signed out,
- `created_at`,
- `impersonator_id`, when an admin did it while [impersonating](impersonation.md) the person. `wasImpersonated()` and the `impersonator` relation tell you who.

To show a readable device name, use `Haztakki\Auth\Support\DeviceName::fromUserAgent($entry->user_agent)`.

## What's recorded

**Signing in and confirming identity**

- `signed_in` is any sign-in. `details` has `remembered` when remember me was chosen, and `by_remember_cookie` when the remember cookie signed the device back in.
- `signed_out`
- `sign_in_failed` is a wrong password for an existing account.
- `signed_in_from_new_device` is a sign-in from a new device or country.
- `identity_confirmed` means the person [confirmed who they are](confirming-identity.md), with the `method` used.

**Passwords, email and phone**

- `password_changed`, `password_reset`
- `email_verified`, `email_changed`, `account_reclaimed`
- `phone_changed`

**Two-factor authentication**

- `two_factor_enabled`, `two_factor_disabled`
- `two_factor_recovery_codes_regenerated`, `two_factor_recovery_code_used`
- `two_factor_challenge_failed` is a wrong code at the two-factor challenge, which means someone got past the first step, such as the password.
- `two_factor_reset_requested`, `two_factor_reset_cancelled`, `two_factor_reset_completed`

**Passkeys and devices**

- `passkey_added`, `passkey_removed`, with the passkey's `name`
- `device_trusted`, `devices_signed_out`

**Accounts**

- `user_invited`, with `invited_by` and `via` (`email` or `sms`)
- `invitation_accepted`
- `account_deletion_scheduled`, `account_deletion_cancelled`
- `impersonation_started`, `impersonation_ended`

Each [security event](events.md#security-events) is recorded under its `type()`.

## Recording your own entries

```php
use Haztakki\Auth\Services\SecurityLogService;

public function store(Request $request, SecurityLogService $securityLogService): RedirectResponse
{
    // ...

    $securityLogService->record($request->user(), 'data_exported', [
        'format' => 'csv',
    ]);

    return back();
}
```

Never put secrets in `details`.

## Pruning

Entries older than `security_log.retention_in_days`, 365 by default, are removed by [`haztakki:auth:prune`](commands.md#haztakkiauthprune).
