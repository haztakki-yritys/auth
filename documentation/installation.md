# Installation

- [Introduction](#introduction)
- [Requirements](#requirements)
- [Installing the package](#installing-the-package)
- [Extending the user model](#extending-the-user-model)
- [Publishing the configuration and migrations](#publishing-the-configuration-and-migrations)
- [Next steps](#next-steps)

## Introduction

This page takes you from a fresh Laravel application to one that's ready for your sign-in pages. Auth provides the back end, and you build the routes and pages.

## Requirements

- PHP 8.5 with the `intl` and `openssl` extensions
- Laravel 13
- A session driver other than `cookie`, if you use [devices](devices.md)

## Installing the package

Install Auth with Composer:

```bash
composer require haztakki-yritys/auth
```

The service provider registers itself.

## Extending the user model

Your user model must extend the package's `User`:

```php
<?php

declare(strict_types=1);

namespace App\Models;

use Haztakki\Auth\Models\User as Authenticatable;

final class User extends Authenticatable
{
    // …
}
```

Your model can keep its own `#[Fillable]`, `#[Hidden]`, and `casts()`. The package merges its own into them.

> [!NOTE]
> Auth finds your model through the `users` auth provider in `config/auth.php`, or the provider of the [guard](configuration.md#guard) you set. To use another model, set `models.user` in [the configuration](configuration.md).

## Publishing the configuration and migrations

Choose your [identifier](identifiers.md) before you migrate. With the default, `UlidIdentifier`, add a `ulid` column to your `users` table, as [Your users table](identifiers.md#your-users-table) shows.

> [!WARNING]
> Auth stores and looks up email addresses in lowercase. Lowercase any existing addresses before you migrate, or those people can't sign in on databases that compare case-sensitively, such as PostgreSQL and SQLite.

Publish the configuration file and the migrations, then migrate:

```bash
php artisan vendor:publish --tag=haztakki-auth-config
php artisan vendor:publish --tag=haztakki-auth-migrations
php artisan migrate
```

Auth expects the `users` table from Laravel's default migration, with its `name`, `email`, `email_verified_at`, `password`, and `remember_token` columns. The migrations add Auth's columns to that table. They also create the `device_sessions`, `one_time_codes`, `passkeys`, `reclaimable_emails`, `recognised_devices`, `security_events`, and `social_accounts` tables, with the identifier's column on `device_sessions` and `passkeys`. Each migration makes one change and has no `down()`, as migrations only go forward.

> [!WARNING]
> Don't publish laravel/passkeys' own migration. Auth's migrations create the passkeys table.

If your application already has some of these columns or tables, such as from Fortify or laravel/passkeys, delete the published migrations that add them before you migrate.

## Next steps

Auth registers no routes or pages. Next:

1. Add the [device middleware](devices.md#setting-up) and the [routes your application needs](routes.md#named-routes-your-application-needs).
2. Build your sign-in page with [`SignInService`](signing-in.md).
3. Switch off any [features](configuration.md#features) you don't need.
4. Schedule the [cleanup commands](commands.md#scheduling).
