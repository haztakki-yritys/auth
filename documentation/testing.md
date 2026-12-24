# Testing

- [Introduction](#introduction)
- [Setting up](#setting-up)
- [SMS](#sms)
- [Emailed codes](#emailed-codes)
- [Signing in with a device](#signing-in-with-a-device)
- [Applications](#applications)
- [Two-factor codes](#two-factor-codes)
- [Security emails](#security-emails)
- [The security log](#the-security-log)
- [Providers](#providers)
- [Confirming identity](#confirming-identity)

## Introduction

Auth's `InteractsWithAuth` trait adds helpers for testing your sign-in pages and account features, such as fake SMS, emailed, and two-factor codes, device sign-ins, and assertions for security emails and the log.

## Setting up

Add the `InteractsWithAuth` trait to your base test case:

```php
<?php

declare(strict_types=1);

namespace Tests;

use Haztakki\Auth\Testing\InteractsWithAuth;
use Illuminate\Foundation\Testing\TestCase as BaseTestCase;

abstract class TestCase extends BaseTestCase
{
    use InteractsWithAuth;
}
```

## SMS

`fakeSms()` keeps SMS messages instead of sending them, and returns the fake. Messages go out through a queued job, so they reach the fake when tests use the `sync` queue, as Laravel's default `phpunit.xml` does:

```php
$sms = $this->fakeSms();

$this->post('/login/phone', ['phone' => '+358401234567']);

$sms->assertSentTo('+358401234567');

$this->post('/login/phone/verify', [
    'phone' => '+358401234567',
    'code' => $sms->lastCode(),
]);
```

`lastCode()` returns the code from the last SMS, and fails if the message doesn't hold exactly one. `assertNothingSent()` checks no SMS was sent. `lastMessage()` returns the whole of the last SMS, such as an [invitation](invitations.md#inviting-by-sms) with its link.

## Emailed codes

With notifications faked, `emailedCode()` reads the last code emailed to a user. It reads sign-in codes by default. Pass `OneTimeCodePurpose::NewDevice` for a new device check code:

```php
use Haztakki\Auth\Enums\OneTimeCodePurpose;

Notification::fake();

$this->post('/login/email', ['email' => $user->email]);

$this->post('/login/email/verify', [
    'email' => $user->email,
    'code' => $this->emailedCode($user),
]);

$this->emailedCode($user, OneTimeCodePurpose::NewDevice);
```

## Signing in with a device

`actingAsWithDevice()` signs a user in like `actingAs()`, and records their device, so device lists, remote sign-out, and `$user->currentDevice()` work in the requests that follow:

```php
$this->actingAsWithDevice($user)
    ->get('/account/devices')
    ->assertSee('Safari on macOS');

$device = $this->recordedDevice($user);
```

The device's user agent is Safari on macOS unless you pass your own as the second argument. `recordedDevice()` returns the device it recorded.

## Applications

`actingAsDevice()` acts as an application signed in with a token. Each request is sent as that application sends it, with its abilities, until its token is revoked:

```php
$device = $this->actingAsDevice($user, ['drive:read']);

$this->getJson('/api/files')->assertOk();

$this->postJson('/api/files')->assertForbidden();
```

Nothing is skipped. Each request carries the token and a new DPoP proof, with a current nonce, and goes through the same checks as a real application's. With `tokens.dpop` set to `off`, it sends a bearer token instead. Requests are sent over HTTPS, as tokens are refused over plain HTTP. A request that sets its own `Authorization` header is left as it is. As the token is really issued, `actingAsDevice()` fires `DeviceTokenIssued` and writes a `device_token_issued` security log entry, so fake events or check the log after it, not before.

Use it rather than `actingAs($user, 'token')`, which has no device, so a route with `RequireAbility` refuses it. Pass `guard` to check it against another token guard, and `client` or `key` to choose the application or its `DpopKey`.

To test proofs themselves, send the request yourself, signed with a `DpopKey`:

```php
use Haztakki\Auth\Testing\DpopKey;

$key = new DpopKey;

$token = $this->signInWithClient($user, $this->fakeClient(key: $key))->token->token;

$url = 'https://example.test/api/files';

$this->getJson($url, [
    'Authorization' => 'DPoP '.$token,
    'DPoP' => $key->proof('GET', $url, accessToken: $token),
])->assertOk();
```

- `signInWithClient()` signs an application in without the code checks, and returns the `ClientSignIn` the application would get.
- `fakeClient()` makes a `Client` with its own key.
- `assertTokenRevoked()` and `assertTokenActive()` check a token, or its device.

When no token key is set, these helpers set one for the test.

To test passkeys, `FakePasskey` answers the options Auth returns as Credential Manager would, with a real key, so every WebAuthn check runs:

```php
use Haztakki\Auth\Testing\FakePasskey;

$passkey = new FakePasskey;
$credential = $passkey->register($options); // after registrationOptions()
$credential = $passkey->use($options); // after passkeyOptions()
```

It reports `app.url` as its origin. Pass another, such as `AndroidOrigin::fromFingerprint($fingerprint)`, to test an Android application.

## Two-factor codes

`twoFactorCode()` returns the user's current two-factor code:

```php
use Haztakki\Auth\Enums\ConfirmationMethod;

$user = User::factory()->create();

$this->confirmIdentity($user, ConfirmationMethod::Password);

$user->enableTwoFactor();

$user->confirmTwoFactor($this->twoFactorCode($user));
```

`enableTwoFactor()` needs a recent identity confirmation, which [`confirmIdentity()`](#confirming-identity) marks.

Each code works once, so call `$this->travel(30)->seconds()` before using another.

## Security emails

Fake notifications, then assert by the email's name in the `notifications` configuration, or by its class:

```php
Notification::fake();

$this->actingAs($user)->put('/account/password', [
    'current_password' => 'password',
    'password' => 'new-password',
    'password_confirmation' => 'new-password',
]);

$this->assertSecurityEmailSent($user, 'password_changed');
$this->assertSecurityEmailNotSent($user, 'two_factor_changed');
```

`assertSecurityEmailSent()` only sees emails sent to the user. Some go to another address, such as `confirm_email_change` to the new address, the copy of `email_changed` to the old address, and `account_reclaimed` to the address it replaced. Use Laravel's `assertSentOnDemand()` for those:

```php
use Haztakki\Auth\Notifications\EmailChanged;
use Illuminate\Notifications\AnonymousNotifiable;

Notification::assertSentOnDemand(EmailChanged::class, function (EmailChanged $notification, array $channels, AnonymousNotifiable $notifiable): bool {
    return $notifiable->routes['mail'] === 'old@example.com';
});
```

## The security log

```php
$this->assertSecurityLogged($user, 'password_changed');
$this->assertSecurityNotLogged($user, 'two_factor_disabled');
```

You can pass an event class instead of a type, such as `Haztakki\Auth\Events\PasswordChanged::class`. A misspelt class then fails the test, where a misspelt type would let `assertSecurityNotLogged()` pass quietly. A class that isn't a security event, such as the `PasswordChanged` notification, also fails.

## Providers

`FakeSocialProvider` stands in for a [provider](social-sign-in.md). Register it under the name your code uses, and choose who it signs in as:

```php
use Haztakki\Auth\Testing\FakeSocialProvider;

$provider = FakeSocialProvider::register('apple', 'Apple')
    ->signsInAs('001234.abcd', 'ada@example.com', emailVerified: true, name: 'Ada');
```

It answers both the redirect and the token. `fails()` makes it refuse the person, and `withoutRedirect()` or `withoutTokens()` makes it support only one of the two. After a token sign-in, `$provider->token` and `$provider->nonce` hold what it was sent.

## Confirming identity

Turning off two-factor authentication, and seeing its recovery codes, need a recent confirmation with a second factor. `confirmIdentity()` marks it in a test:

```php
$this->confirmIdentity($user);

$user->disableTwoFactor();
```

Pass a `ConfirmationMethod` to confirm another way, such as `ConfirmationMethod::Password`.
