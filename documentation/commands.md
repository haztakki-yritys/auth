# Commands

- [Introduction](#introduction)
- [`haztakki:auth:prune`](#haztakkiauthprune)
- [`haztakki:auth:delete-accounts`](#haztakkiauthdelete-accounts)
- [`haztakki:auth:revoke-tokens`](#haztakkiauthrevoke-tokens)
- [`haztakki:auth:token-key`](#haztakkiauthtoken-key)
- [Scheduling](#scheduling)

## Introduction

Auth includes two Artisan commands that clean up, and three for [application tokens](api-clients.md).

## `haztakki:auth:prune`

```bash
php artisan haztakki:auth:prune
```

Removes:

- one-time codes that expired or were used more than a day ago,
- device sessions that outlived the session lifetime, and application tokens that expired or went unused for `tokens.idle_expiry_in_days`, firing `DeviceSessionEnded` for each,
- recognised devices unseen for `recognised_devices.retention_in_days`,
- security log entries older than `security_log.retention_in_days`,
- addresses held for [reclaim links](profile.md#reclaiming-an-account) that have expired.

## `haztakki:auth:delete-accounts`

```bash
php artisan haztakki:auth:delete-accounts
```

Deletes accounts whose [deletion](account-deletion.md) grace period has ended. With the `account_deletion` feature off, it does nothing and says so.

## `haztakki:auth:revoke-tokens`

```bash
php artisan haztakki:auth:revoke-tokens 9b1d...
php artisan haztakki:auth:revoke-tokens --force
```

Signs out every application of the user with that identifier, or, with no identifier, of everyone, after asking. Browser sessions are left alone.

## `haztakki:auth:token-key`

```bash
php artisan haztakki:auth:token-key
php artisan haztakki:auth:token-key:status
```

The first prints a new token key and writes nothing. The second checks the configured key and counts the tokens still stored under a previous one. See [The token key](api-clients.md#the-token-key).

## Scheduling

Run both cleanup commands daily, in `routes/console.php`:

```php
use Illuminate\Support\Facades\Schedule;

Schedule::command('haztakki:auth:prune')->daily();
Schedule::command('haztakki:auth:delete-accounts')->daily();
```
