# Validation rules

- [Introduction](#introduction)
- [`DefaultPassword`](#defaultpassword)
- [`InternationalPhone`](#internationalphone)
- [`RememberChoice`](#rememberchoice)
- [`NotTakenByAnotherUser`](#nottakenbyanotheruser)

## Introduction

Auth includes validation rules for passwords, phone numbers, remember me choices, and unique email addresses and phone numbers. The rules are in `Haztakki\Auth\Rules`.

## `DefaultPassword`

Applies your application's `Password::defaults()`:

```php
use Haztakki\Auth\Rules\DefaultPassword;

'password' => ['required', 'string', 'confirmed', new DefaultPassword],
```

Set the defaults in a service provider, as described in [Laravel's documentation](https://laravel.com/docs/validation#defining-default-password-rules).

## `InternationalPhone`

Checks a number is in international format, such as `+358401234567`, using `phone.pattern`:

```php
use Haztakki\Auth\Rules\InternationalPhone;

'phone' => ['nullable', new InternationalPhone],
```

## `RememberChoice`

Checks the value is one of the [remember me](remember-me.md) choices in the `remember` configuration:

```php
use Haztakki\Auth\Rules\RememberChoice;

'remember' => ['nullable', new RememberChoice],
```

## `NotTakenByAnotherUser`

Checks no other user has the value in any of the given columns, ignoring the signed-in user. Email addresses are compared in lowercase, and an address held for another account's [reclaim link](profile.md#reclaiming-an-account) counts as taken:

```php
use Haztakki\Auth\Rules\NotTakenByAnotherUser;

'email' => ['required', 'email', new NotTakenByAnotherUser(['email'])],
'phone' => ['nullable', new NotTakenByAnotherUser(['phone'])],
```

When an administrator edits another user, pass that user as `ignore`. When nobody should be ignored, such as when [inviting someone](invitations.md), use `ignoringNobody()`:

```php
new NotTakenByAnotherUser(['email'], ignore: $user);

NotTakenByAnotherUser::ignoringNobody(['email']);
```

> [!WARNING]
> Only pass confirmed columns, such as `email` and `phone`. Checking `pending_email` would let anyone block an address by starting a change to it.
