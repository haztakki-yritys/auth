# Remember me

- [Introduction](#introduction)
- [Choices](#choices)
- [Offering a choice](#offering-a-choice)
- [How remembering works](#how-remembering-works)

## Introduction

Every way of [signing in](signing-in.md) takes a `$remember` argument:

- the name of one of your choices, such as `'week'`,
- `true`, for your default choice,
- `false` or `null`, to forget the person when their session ends.

A form with a single "remember me" checkbox can pass `$request->boolean('remember')`.

## Choices

Set the choices in the configuration, in minutes, with `null` meaning forever:

```php
'remember' => [
    'choices_in_minutes' => [
        'day' => 60 * 24,
        'week' => 60 * 24 * 7,
        'month' => 60 * 24 * 30,
        'forever' => null,
    ],
    'default' => 'forever',
],
```

Browsers keep a cookie for 400 days at most, so `forever` lasts 400 days, and is renewed each time it signs the device back in.

## Offering a choice

Validate what your form sends with the [`RememberChoice`](validation.md#rememberchoice) rule:

```php
use Haztakki\Auth\Rules\RememberChoice;

$request->validate([
    'email' => ['required', 'string', 'email'],
    'password' => ['required', 'string'],
    'remember' => ['nullable', new RememberChoice],
]);

$result = $signInService->attemptPassword(
    $request->string('email')->toString(),
    $request->string('password')->toString(),
    $request->input('remember') ?? false,
    $request,
);
```

To list the choices in your form, use `Haztakki\Auth\AuthConfiguration::rememberChoices()`. It returns each choice's minutes keyed by name, with `null` for forever.

`RememberService::current()` gives this session's choice and when it ends, and `remainingMinutes()` how long its cookie has left.

Each [device](devices.md#listing-devices) records the choice it signed in with.

## How remembering works

The server enforces each choice, not just the browser. The choice and when it ends are kept in an encrypted `remember_choice` cookie beside Laravel's remember cookie. Once a choice ends, a copied cookie no longer signs anyone in. Removing a choice from the configuration stops it working too.

Passkey sign-ins, and any `Auth::login($user, true)` in your application, get the default choice.

For an [application](api-clients.md#remember-me), the choice sets when its token ends. With no choice, or one that lasts forever, it lasts until it goes unused for `tokens.idle_expiry_in_days`.

[Signing out other devices](devices.md#signing-devices-out) or changing the password stops every other remembered device from signing back in.
