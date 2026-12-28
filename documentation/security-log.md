# Security log

- [Introduction](#introduction)
- [Reading the log](#reading-the-log)
- [What's recorded](#whats-recorded)
- [Recording your own entries](#recording-your-own-entries)
- [Changes made by someone else](#changes-made-by-someone-else)
- [Pruning](#pruning)

## Introduction

Auth records every sign-in, failed attempt, and security change, so a person can look back at what happened to their account, and support can answer "did I sign in from Estonia?". The log is data only, and how you show it is up to you.

Requires the `security_log` [feature](configuration.md#features), which is on by default.

## Reading the log

```php
$entries = $user->securityEvents()
    ->limit(50)
    ->get();
```

`securityEvents()` returns entries newest first. Each is a `Haztakki\Auth\Models\SecurityEvent` with:

- `type`, such as `signed_in` or `password_changed`,
- `ip_address` and `user_agent`, from the request that caused it,
- `details`, an array of extra facts, such as which device was signed out,
- `created_at`,
- `impersonator_id`, when an administrator did it while [impersonating](impersonation.md) the person. `wasImpersonated()` and the `impersonator` relation tell you who,
- `actor_id`, when [someone else](#changes-made-by-someone-else) changed the account from their own. `wasMadeBySomeoneElse()` and the `actor` relation tell you who.

To show a readable device name, use `Haztakki\Auth\Support\DeviceName::fromUserAgent($entry->user_agent)`. An application's entries name the application in `details.app`, as its user agent is only its HTTP library's.

## What's recorded

**Signing in and confirming identity**

- `signed_in` is any sign-in. `details` has `remembered` when remember me was chosen, `by_remember_cookie` when the remember cookie signed the device back in, `app` with the application's name when an [application](api-clients.md) signed in, and `provider` when a [provider](social-sign-in.md) signed them in.
- `signed_out`
- `sign_in_failed` is a wrong password for an existing account.
- `signed_in_from_new_device` is a sign-in from a new device or country.
- `identity_confirmed` means the person [confirmed who they are](confirming-identity.md), with the `method` used.

**Passwords, email, and phone**

- `password_changed`, `password_reset`
- `email_verified`, `email_changed`, `account_reclaimed`, `stolen_account_returned`
- `phone_changed`

**Two-factor authentication**

- `two_factor_enabled`, `two_factor_disabled`
- `two_factor_recovery_codes_regenerated`, `two_factor_recovery_code_used`
- `two_factor_challenge_failed` is a wrong code at the two-factor challenge, which means someone got past the first step, such as the password.
- `two_factor_reset_requested`, `two_factor_reset_cancelled`, `two_factor_reset_completed`

**Passkeys and devices**

- `passkey_added`, `passkey_removed`, with the passkey's `name`
- `social_account_linked`, `social_account_unlinked`, with the [`provider`](social-sign-in.md)
- `device_trusted`, `devices_signed_out`
- `device_token_issued`, with the `device`, `client_name`, `device_name`, and whether the token is `bound` to a DPoP key
- `device_token_revoked`, with the `device`, `client_name`, `device_name`, and `reason`, when an application signs out or its tokens are revoked. One that just expired isn't logged
- `device_token_proof_failed`, with the `device`, `client_name`, `device_name`, and `reason`, when a token bound to a DPoP key came without a good proof from that key. The `reason` is `wrong_key` (a proof from another key), `proof_missing`, or the proof's error, such as `invalid_dpop_proof`. It can mean someone has a copy of the token but not the key, or the application's clock is wrong. It's logged at most once an hour per token

**Accounts**

- `user_invited`, with `invited_by` and `via` (`email` or `sms`)
- `invitation_accepted`
- `account_deletion_scheduled`, `account_deletion_cancelled`
- `impersonation_started`, `impersonation_ended`

Each [security event](events.md#security-events) is recorded under its `type()`.

The log is per account, so a bad token that belongs to no account isn't in it. When one address keeps sending them, Auth fires [`TokenAddressBlocked`](events.md#tokenaddressblocked) and writes a warning to your application's log instead.

## Recording your own entries

```php
use Haztakki\Auth\Services\SecurityLogService;

public function store(#[CurrentUser] User $user, SecurityLogService $securityLogService): RedirectResponse
{
    // …

    $securityLogService->record($user, 'data_exported', [
        'format' => 'csv',
    ]);

    return Redirect::back();
}
```

Never put secrets in `details`.

## Changes made by someone else

When an administrator changes someone's account from their own, wrap the change in `actingAs()`, and every entry logged meanwhile names them:

```php
$securityLogService->actingAs($administrator, function () use ($user, $profileService): void {
    $profileService->startEmailChange($user, 'new@example.com');
});
```

It returns what the callback returns. To cover a whole group of routes, call it in a middleware:

```php
return $this->securityLogService->actingAs($request->user(), fn (): Response => $next($request));
```

Entries on the administrator's own account name no actor. Jobs queued meanwhile keep the actor, as it's kept in Laravel's hidden [context](https://laravel.com/docs/context), and it's forgotten when the callback ends, even if it throws. If the administrator's account is deleted, their entries stay, with a null `actor_id`.

## Pruning

Entries older than `security_log.retention_in_days`, 365 by default, are removed by [`haztakki:auth:prune`](commands.md#haztakkiauthprune).
