# Commands

- [Introduction](#introduction)
- [`haztakki:auth:prune`](#haztakkiauthprune)
- [`haztakki:auth:delete-accounts`](#haztakkiauthdelete-accounts)
- [Scheduling](#scheduling)

## Introduction

Auth includes two Artisan commands that clean up.

## `haztakki:auth:prune`

```bash
php artisan haztakki:auth:prune
```

Removes:

- one-time codes that expired or were used more than a day ago,
- device sessions that outlived the session lifetime, firing `DeviceSessionEnded` for each,
- recognised devices unseen for `recognised_devices.retention_in_days`,
- security log entries older than `security_log.retention_in_days`,
- addresses held for [reclaim links](profile.md#reclaiming-an-account) that have expired.

## `haztakki:auth:delete-accounts`

```bash
php artisan haztakki:auth:delete-accounts
```

Deletes accounts whose [deletion](account-deletion.md) grace period has ended. With the `account_deletion` feature off, it does nothing and says so.

## Scheduling

Run both cleanup commands daily, in `routes/console.php`:

```php
use Illuminate\Support\Facades\Schedule;

Schedule::command('haztakki:auth:prune')->daily();
Schedule::command('haztakki:auth:delete-accounts')->daily();
```
