# Account deletion

- [Introduction](#introduction)
- [Scheduling a deletion](#scheduling-a-deletion)
- [Deleting accounts that are due](#deleting-accounts-that-are-due)
- [Tidying up](#tidying-up)

## Introduction

Auth deletes an account only after a grace period (`account_deletion.grace_period_in_days`, 14 by default). A person who changes their mind, or whose account was used by someone else to request it, has time to cancel.

Requires the `account_deletion` [feature](configuration.md#features), which is on by default.

## Scheduling a deletion

Protect the route with [`password.confirm`](confirming-identity.md), then call `scheduleDeletion()`:

```php
public function destroy(#[CurrentUser] User $user): RedirectResponse
{
    $user->scheduleDeletion();

    return Redirect::route('profile.edit');
}
```

The person is emailed the date. Until then the account works as normal, so show them a way to cancel:

```php
$user->isScheduledForDeletion();
$user->deletion_scheduled_at;

$user->cancelDeletion();
```

`cancelDeletion()` returns whether a deletion was scheduled, and emails the person when one was. Scheduling again keeps the original date.

## Deleting accounts that are due

Schedule [`haztakki:auth:delete-accounts`](commands.md#scheduling) to run daily.

Each account is deleted with your model's own `delete()`, so a model that uses `SoftDeletes` keeps doing so. When the row is actually deleted, rather than soft deleted, Auth's rows for it are deleted too, such as its devices, passkeys, linked providers, and security log.

## Tidying up

Listen for `AccountDeleting` to remove anything of yours tied to the account before it goes:

```php
use Haztakki\Auth\Events\AccountDeleting;
use Illuminate\Support\Facades\Event;

Event::listen(function (AccountDeleting $event): void {
    $event->user->uploads->each->delete();
});
```

`AccountDeleting` fires inside the transaction that deletes the account, after Auth checks the deletion is still due, so a deletion cancelled moments earlier fires nothing. If a listener throws, or your model refuses to be deleted, the account is kept and everything in the transaction is rolled back. The exception is reported, and the command carries on with the next account. Files and other things outside the database aren't rolled back, so queue that work from `AccountDeleted` instead when it can't be undone.

`AccountDeleted` follows, with the account's `userKey` and `email`. `email` is `null` for an account that had no address.
