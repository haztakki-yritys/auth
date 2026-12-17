# Identifiers

- [Introduction](#introduction)
- [Choosing an identifier](#choosing-an-identifier)
    - [UUIDs](#uuids)
    - [Sqids](#sqids)
- [Using identifiers](#using-identifiers)
- [Route model binding](#route-model-binding)
- [Writing your own identifier](#writing-your-own-identifier)

## Introduction

Users, devices, and passkeys appear in links, routes, and broadcast channels by an identifier. You choose what that identifier is with a class in the configuration:

```php
use Haztakki\Auth\Identifiers\UuidIdentifier;

'identifier' => UuidIdentifier::class,
```

The numeric `id` always stays the primary key. Only what appears outside the application changes.

> [!WARNING]
> Changing the identifier changes every link already sent, such as verification and email change links.

## Choosing an identifier

Auth includes three identifiers. You can also [write your own](#writing-your-own-identifier).

| Class | Looks like | Notes |
|---|---|---|
| `KeyIdentifier` | `42` | The default. Shows how many rows there are. |
| `UuidIdentifier` | `019ae4d2-…` | A time-ordered UUID, stored in the `uuid` column. |
| `SqidIdentifier` | `usr_Lk3x9vQp` | A short code made from the `id`. Nothing extra is stored. |

All three are in `Haztakki\Auth\Identifiers`.

### UUIDs

Auth's own tables have a `uuid` column, but your `users` table doesn't. To use `UuidIdentifier`, add one in a migration of your own, and give existing users a UUID before making it required:

```php
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

Schema::table('users', function (Blueprint $table): void {
    $table->uuid('uuid')->nullable()->unique();
});

DB::table('users')->whereNull('uuid')->lazyById()->each(function (object $user): void {
    DB::table('users')->where('id', $user->id)->update(['uuid' => (string) Str::uuid7()]);
});
```

New users get a UUID automatically once `UuidIdentifier` is configured.

### Sqids

`SqidIdentifier` uses [red-explosion/laravel-sqids](https://github.com/red-explosion/laravel-sqids), which you install yourself:

```bash
composer require red-explosion/laravel-sqids
```

Its configuration, published with `php artisan vendor:publish --tag=sqids-config`, sets the alphabet, length, and prefixes.

## Using identifiers

```php
$user->identifier();

User::findByIdentifier($value);
```

`findByIdentifier()` only matches the configured identifier. A value that can't be an identifier finds nothing, rather than throwing.

## Route model binding

Models bind by the configured identifier, and `route()` fills it in:

```php
use App\Models\User;
use Haztakki\Auth\Models\DeviceSession;

Route::get('/admin/users/{user}', function (User $user) {
    // ...
})->name('admin.users.show');

route('admin.users.show', $user); // /admin/users/019ae4d2-…

Route::delete('/account/devices/{deviceSession}', function (DeviceSession $deviceSession) {
    // ...
});
```

laravel/passkeys' own `{passkey}` routes bind the same way. A route that names a column, such as `{user:email}`, binds by that column instead.

## Writing your own identifier

Implement `Haztakki\Auth\Contracts\Identifier`:

```php
<?php

namespace App\Auth;

use Haztakki\Auth\Contracts\Identifier;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;

class HandleIdentifier implements Identifier
{
    public function name(): string
    {
        return 'handle';
    }

    public function for(Model $model): string
    {
        return (string) $model->getAttribute('handle');
    }

    public function scope(Builder $query, mixed $identifier): void
    {
        $query->where($query->qualifyColumn('handle'), is_string($identifier) ? $identifier : '');
    }
}
```

- `name()` is the name a route can use as its binding field, such as `{user:handle}`.
- `for()` returns a model's identifier.
- `scope()` narrows a query to the model with that identifier. A value that can't be an identifier must match nothing, rather than throw.

It's used for users, devices, and passkeys, so each of those tables needs the column it reads.

Then set it in the configuration:

```php
'identifier' => App\Auth\HandleIdentifier::class,
```
