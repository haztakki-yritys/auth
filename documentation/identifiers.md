# Identifiers

- [Introduction](#introduction)
- [Choosing an identifier](#choosing-an-identifier)
    - [Your users table](#your-users-table)
    - [Sqids](#sqids)
- [ULID keys](#ulid-keys)
- [Using identifiers](#using-identifiers)
- [Route model binding](#route-model-binding)
- [Switching after you've migrated](#switching-after-youve-migrated)
- [Writing your own identifier](#writing-your-own-identifier)

## Introduction

Users, devices, and passkeys appear in links, routes, and broadcast channels by an identifier. You choose what that identifier is with a class in the configuration. Set it before you migrate, because the migrations add the column a ULID or UUID is stored in.

```php
use Haztakki\Auth\Identifiers\UlidIdentifier;

'identifier' => UlidIdentifier::class,
```

The `id` always stays the primary key. Only what appears outside the application changes. The `id` is a number unless you give your tables [ULID keys](#ulid-keys).

> [!WARNING]
> Changing the identifier changes every link already sent, such as verification and email change links.

## Choosing an identifier

Auth includes four identifiers. You can also [write your own](#writing-your-own-identifier).

| Class | Looks like | Stored in |
|---|---|---|
| `UlidIdentifier` | `01JFX3…` | A `ulid` column. It's the default. |
| `UuidIdentifier` | `019ae4d2-…` | A `uuid` column, with a time-ordered UUID |
| `KeyIdentifier` | `42`, or the ULID or UUID your keys are | Nothing. A number shows how many rows there are. |
| `SqidIdentifier` | `usr_Lk3x9vQp` | Nothing. It's a short code made from the `id`, which must be a number. |

All four are in `Haztakki\Auth\Identifiers`.

### Your users table

Auth's migrations add the identifier's column to the `device_sessions` and `passkeys` tables, but not to `users`, which belongs to your application. With `UlidIdentifier`, `UuidIdentifier`, or another identifier stored in a column, add that column to `users` yourself.

In a new application, add it to the `users` migration, after `id`:

```php
Schema::create('users', function (Blueprint $table): void {
    $table->id();
    $table->ulid()->unique();

    // ...
});
```

When the table already has users, add the column as nullable and fill it in a migration of your own:

```php
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

Schema::table('users', function (Blueprint $table): void {
    $table->ulid()->nullable()->unique()->after('id');
});

DB::table('users')
    ->whereNull('ulid')
    ->lazyById()
    ->each(function (object $user): void {
        DB::table('users')
            ->where('id', $user->id)
            ->update(['ulid' => (string) Str::ulid()]);
    });
```

For `UuidIdentifier`, use `$table->uuid()` and `Str::uuid7()` instead. New users get their identifier automatically. Until the column is there, creating a user throws a `LogicException` that names the missing column.

`KeyIdentifier` and `SqidIdentifier` need no column.

### Sqids

`SqidIdentifier` uses [red-explosion/laravel-sqids](https://github.com/red-explosion/laravel-sqids), which you install yourself:

```bash
composer require red-explosion/laravel-sqids
```

Its configuration, published with `php artisan vendor:publish --tag=sqids-config`, sets the alphabet, length, and prefixes.

## ULID keys

To make every `id` a ULID, publish the migrations and change them before you migrate. Replace `$table->id()` with `$table->ulid('id')->primary()` in your `users` migration and in each of Auth's `create_…_table` migrations.

Then add `HasUlidKey` to your user model, and to a subclass of each of Auth's other models:

```php
<?php

declare(strict_types=1);

namespace App\Models;

use Haztakki\Auth\Models\Concerns\HasUlidKey;
use Haztakki\Auth\Models\DeviceSession as AuthDeviceSession;

final class DeviceSession extends AuthDeviceSession
{
    use HasUlidKey;
}
```

Name each one under `models` in the configuration, as [Models and tables](configuration.md#models-and-tables) shows. There are seven besides the user model, which are `device_session`, `one_time_code`, `passkey`, `reclaimable_email`, `recognised_device`, `security_event`, and `social_account`.

Auth's migrations make each `user_id` to match your user model's key, so those follow without a change, as long as the model has `HasUlidKey` before you migrate. `HasUlidKey` writes ULIDs in lower case.

> [!WARNING]
> Don't add Laravel's own `HasUlids` to Auth's models, as PHP stops with an error. Both say how a model is found from a route, and `HasUlidKey` is `HasUlids` with that settled.

With ULID keys, `KeyIdentifier` shows the key itself, so no table needs a second column for its identifier:

```php
use Haztakki\Auth\Identifiers\KeyIdentifier;

'identifier' => KeyIdentifier::class,
```

It finds a ULID or UUID key whatever case it's given in. `SqidIdentifier` needs numbers, so it can't be used with ULID keys.

## Using identifiers

```php
$user->identifier();

User::findByIdentifier($value);

DeviceSession::query()
    ->whereIdentifier($value)
    ->first();
```

`findByIdentifier()` and `whereIdentifier()` only match the configured identifier. A value that can't be an identifier finds nothing, rather than throwing. ULIDs and UUIDs are found whatever their case, on every database.

## Route model binding

Models bind by the configured identifier, and `URL::route()` fills it in:

```php
use App\Models\User;
use Haztakki\Auth\Models\DeviceSession;

Route::get('/administration/users/{user}', function (User $user): View {
    // …
})->name('administration.users.show');

URL::route('administration.users.show', $user); // /administration/users/01JFX3…

Route::delete('/account/devices/{deviceSession}', function (DeviceSession $deviceSession): RedirectResponse {
    // …
});
```

laravel/passkeys' own `{passkey}` routes bind the same way. A route that names a column, such as `{user:email}`, binds by that column instead.

## Switching after you've migrated

A ULID or UUID needs its column on `users`, `device_sessions`, and `passkeys`. Add it to each table in a migration of your own, and fill it for the rows that already exist, as [Your users table](#your-users-table) shows. New rows get their identifier automatically.

The column of the identifier you're leaving is no longer filled. Drop it, or make it nullable, or new devices and passkeys fail to save:

```php
foreach (['device_sessions', 'passkeys'] as $table) {
    Schema::table($table, function (Blueprint $table): void {
        $table->dropUnique(['uuid']);
        $table->dropColumn('uuid');
    });
}
```

## Writing your own identifier

When the identifier is stored in a column, extend `ColumnIdentifier`:

```php
<?php

declare(strict_types=1);

namespace App\Auth;

use Haztakki\Auth\Identifiers\ColumnIdentifier;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Str;

final class PublicIdIdentifier extends ColumnIdentifier
{
    public function defineColumn(Blueprint $table): void
    {
        $table->ulid($this->column())->unique();
    }

    protected function column(): string
    {
        return 'public_id';
    }

    protected function generate(): string
    {
        return (string) Str::ulid();
    }

    protected function isValid(string $identifier): bool
    {
        return Str::isUlid($identifier);
    }
}
```

The migrations call `defineColumn()` to add the column to `device_sessions` and `passkeys`. Add it to `users` yourself.

To store and look up identifiers in one case, override `normalise()`, as `UlidIdentifier` does to upper-case them.

Anything else implements `Haztakki\Auth\Contracts\Identifier`:

```php
<?php

declare(strict_types=1);

namespace App\Auth;

use Haztakki\Auth\Contracts\Identifier;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;

final class HandleIdentifier implements Identifier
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

    public function assign(Model $model): void {}
}
```

- `name()` is the name a route can use as its binding field, such as `{user:handle}`.
- `for()` returns a model's identifier.
- `scope()` narrows a query to the model with that identifier. A value that can't be an identifier must match nothing, rather than throw.
- `assign()` runs as a user, device, or passkey is created, to fill in its identifier. Leave it empty when there's nothing to store.

It's used for users, devices, and passkeys, so each of those tables needs the column it reads.

Then set it in the configuration:

```php
'identifier' => App\Auth\PublicIdIdentifier::class,
```
