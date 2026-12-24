# Devices

- [Introduction](#introduction)
- [Setting up](#setting-up)
- [Listing devices](#listing-devices)
- [Signing devices out](#signing-devices-out)
- [Signing someone out as an administrator](#signing-someone-out-as-an-administrator)
- [Broadcasting sign-outs](#broadcasting-sign-outs)
- [Without device sessions](#without-device-sessions)
- [Configuration](#configuration)

## Introduction

Auth records each device a person is signed in on, so they can see where they're signed in and sign out a device they've lost. Requires the `device_sessions` [feature](configuration.md#features), and a session driver other than `cookie`.

## Setting up

Add the middleware to the `web` group in `bootstrap/app.php`:

```php
use Haztakki\Auth\Http\Middleware\HandleRemoteSignOut;
use Haztakki\Auth\Http\Middleware\TrackDeviceSession;

->withMiddleware(function (Middleware $middleware): void {
    $middleware->web(append: [
        HandleRemoteSignOut::class,
        TrackDeviceSession::class,
    ]);
})
```

## Listing devices

```php
use Illuminate\Contracts\View\View as ViewContract;
use Illuminate\Support\Facades\View;

public function index(#[CurrentUser] User $user): ViewContract
{
    return View::make('account.devices', [
        'devices' => $user->activeDevices(),
        'current' => $user->currentDevice(),
    ]);
}
```

Each device is a `DeviceSession`, with:

- `ip_address`, `user_agent`, and `last_activity`,
- `remember_choice`, the [remember me](remember-me.md) choice it signed in with, or `null`,
- `remembered_until`, when that choice ends, or `null` when it isn't remembered or is remembered forever.

`isRemembered()` and `isRememberedForever()` tell those apart. To show a readable name, use `DeviceName::for($device)`. It gives "Safari on macOS" for a browser, or the device and application names the application gave, such as "Pixel 9 · Notes", for an application.

An [application](api-clients.md) signed in with a token is a device too. `isToken()` tells it apart from a browser, and it also has `client_name`, `client_platform`, `client_version`, `device_name`, `expires_at`, and `abilities`.

`session_id`, `user_id`, `token_hash`, `token_key_id`, `dpop_jkt`, `confirmed_at`, and `confirmed_method` are hidden from arrays and JSON. Use `identifier()` to refer to a device.

```blade
@foreach ($devices as $device)
    <li>
        {{ \Haztakki\Auth\Support\DeviceName::for($device) }}
        @if ($current?->is($device)) (this device) @endif
    </li>
@endforeach
```

## Signing devices out

```php
$user->signOutDevice($device);
$user->signOutDevice($device, note: 'Lost phone');
$user->signOutOtherDevices();
```

Signing out an application revokes its token, and its next request is told why. `signOutOtherDevices()` also ends remember me on every other device, including remembered devices that have been idle so long they're no longer listed.

You can also bind the device in a route by its [identifier](identifiers.md):

```php
use Haztakki\Auth\Models\DeviceSession;

Route::delete('/account/devices/{deviceSession}', function (#[CurrentUser] User $user, DeviceSession $deviceSession): RedirectResponse {
    $user->signOutDevice($deviceSession);

    return Redirect::back();
});
```

`signOutDevice()` takes a `DeviceSession` or its identifier, and returns whether it signed a device out. It only signs out the user's own devices, and never the device being used. The signed-out device's session ends straight away. On its next request, the device is sent to your sign-in page with:

- `?signed_out=` and the reason, such as `signed_out` or `password_changed`,
- `?note=` with a token, when there was a note.

[Messages after a redirect](routes.md#messages-after-a-redirect) shows how to read both.

Changing or resetting a password, and [reclaiming an account](profile.md#reclaiming-an-account), sign out other devices the same way.

## Signing someone out as an administrator

`signOutDevice()` and `signOutOtherDevices()` keep the device making the request signed in, so they're for the person themselves. To sign someone else out everywhere, such as from an administration page, use `AccountSecurityService`:

```php
use Haztakki\Auth\Services\AccountSecurityService;

public function destroy(User $user, AccountSecurityService $accountSecurityService): RedirectResponse
{
    $accountSecurityService->signOutEverywhere($user);

    return Redirect::back();
}
```

It ends every session and remember cookie the person has.

To also secure an account someone else has taken over, use `secureAccount()`:

```php
$accountSecurityService->secureAccount($user);
```

It:

- signs out every device,
- replaces the password with a random one,
- removes the phone number, two-factor authentication, and passkeys,
- forgets trusted and [recognised devices](emails.md#sign-in-alerts),
- cancels a pending email or phone change, an unaccepted invitation, and a scheduled [account deletion](account-deletion.md),
- returns what it removed, such as `['phone', 'two_factor']`.

It sends no email, except when it cancels a scheduled deletion, so tell the person yourself and point them to your forgot password page.

With the `device_sessions` feature off, Auth can't see the sessions, so `signOutEverywhere()` only ends the remember cookies. `secureAccount()` still signs every session out, since it changes the password, which [`AuthenticateSession`](#without-device-sessions) notices.

## Broadcasting sign-outs

Without broadcasting, a signed-out device finds out on its next request. With [Laravel broadcasting](https://laravel.com/docs/broadcasting) set up, its open pages hear about it straight away.

Authorise the channel in `routes/channels.php`:

```php
use App\Models\User;
use Illuminate\Support\Facades\Broadcast;

Broadcast::channel('users.{identifier}', function (User $user, string $identifier): bool {
    return $user->identifier() === $identifier;
});
```

Give each page the user's identifier and its own device's identifier, from `$user->currentDevice()?->identifier()`. Then reload when that device is signed out:

```js
Echo.private(`users.${userIdentifier}`)
    .listen('.sessions.signed-out', (event) => {
        if (event.devices.includes(deviceIdentifier)) {
            window.location.reload();
        }
    });
```

The reload lands the device on your sign-in page. Pages on other devices carry on. The event lists device identifiers only, never session IDs.

## Without device sessions

With the `device_sessions` feature off, Auth can't end other sessions itself. A password change, reset, or reclaim then changes the password and the remember token, and relies on Laravel's `AuthenticateSession` middleware to sign the other devices out on their next request. Add it to the `web` group:

```php
use Illuminate\Session\Middleware\AuthenticateSession;

->withMiddleware(function (Middleware $middleware): void {
    $middleware->web(append: [
        AuthenticateSession::class,
    ]);
})
```

## Configuration

- `device_sessions.refresh_interval_in_seconds` sets how long before a device's last activity is updated again.
- `tokens.idle_expiry_in_days` sets how long an application's token lasts unused. See [Applications and API tokens](api-clients.md#configuration).
- `sign_out_notices.expiry_in_minutes` sets how long a signed-out device keeps being told why. It defaults to the session lifetime for a browser, and lasts at least that long when [`guard`](configuration.md#guard) shares the session with the default guard. An application's notice lasts at least `tokens.idle_expiry_in_days`, or 90 days when that's `null`, as an application may not open for weeks.
- `broadcasting` switches broadcasting off, or renames the channel and the event.
