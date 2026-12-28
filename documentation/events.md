# Events

- [Introduction](#introduction)
- [Listening for every security event](#listening-for-every-security-event)
- [Security events](#security-events)
- [Other events](#other-events)
    - [`AccountDeleting` and `AccountDeleted`](#accountdeleting-and-accountdeleted)
    - [`DeviceSessionEnded`](#devicesessionended)
    - [`TokenAddressBlocked`](#tokenaddressblocked)
    - [`SignOutBroadcast`](#signoutbroadcast)

## Introduction

Auth fires Laravel's own events where they exist, which are `Registered`, `Verified`, `PasswordReset`, `Login`, `Logout`, `CurrentDeviceLogout`, and `Failed`. laravel/passkeys fires `PasskeyRegistered` and `PasskeyDeleted`. Auth's own events, for everything else, are in `Haztakki\Auth\Events`.

## Listening for every security event

Every security event Auth fires itself implements `SecurityActivity`, so one listener can hear them all:

```php
<?php

declare(strict_types=1);

namespace App\Listeners;

use Haztakki\Auth\Events\SecurityActivity;

final class NotifySecurityTeam
{
    public function handle(SecurityActivity $event): void
    {
        // $event->user(), $event->type(), and $event->details()
    }
}
```

`type()` is a name such as `password_changed`, and `details()` holds extra facts, never secrets. The [security log](security-log.md) records each one.

Some things the log records come from Laravel's or laravel/passkeys' own events instead, so listen for those directly:

| Event | Log type |
|---|---|
| `Login` | `signed_in` |
| `Logout`, `CurrentDeviceLogout` | `signed_out` |
| `Failed` | `sign_in_failed` |
| `PasswordReset` | `password_reset` |
| `Verified` | `email_verified` |
| `PasskeyRegistered` | `passkey_added` |
| `PasskeyDeleted` | `passkey_removed` |

## Security events

| Event | When | Properties |
|---|---|---|
| `PasswordChanged` | The person changed their password while signed in | |
| `EmailChanged` | A new email address was confirmed | `oldEmail`, which is `null` for an account's first address, and `newEmail` |
| `AccountReclaimed` | The old address [reclaimed the account](profile.md#reclaiming-an-account) | `email`, `removed` |
| `PhoneChanged` | A phone number was added, replaced, or removed | `change` |
| `StolenAccountReturned` | An administrator [gave the account back](profile.md#giving-a-stolen-account-back) to its owner | `email`, `removed` |
| `TwoFactorEnabled` | Two-factor authentication was turned on | |
| `TwoFactorDisabled` | Two-factor authentication was turned off | |
| `TwoFactorRecoveryCodesRegenerated` | New recovery codes replaced the old ones | |
| `TwoFactorRecoveryCodeUsed` | A recovery code was used | `remaining` |
| `TwoFactorChallengeFailed` | A wrong code was given at the [two-factor challenge](signing-in.md#the-two-factor-challenge), so whoever gave it got past the first step, such as the password | |
| `TwoFactorResetRequested` | Someone asked for a [two-factor reset](two-factor-authentication.md#two-factor-reset) | `availableAt` |
| `TwoFactorResetCancelled` | That request was cancelled | |
| `TwoFactorResetCompleted` | A two-factor reset turned two-factor off | |
| `SocialAccountLinked` | A [provider](social-sign-in.md) was added to the account, including by the sign-in that made it | `provider` |
| `SocialAccountUnlinked` | A provider was removed from the account | `provider` |
| `DeviceTrusted` | The person chose to [skip codes on this device](two-factor-authentication.md#trusted-devices) | `days` |
| `DevicesSignedOutRemotely` | Devices were [signed out](devices.md#signing-devices-out) from elsewhere | `devices`, `reason` |
| `DeviceTokenIssued` | An [application](api-clients.md) signed in and got a token | `device`, a `DeviceSession` |
| `DeviceTokenRevoked` | An application signed out, or its tokens were revoked with `haztakki:auth:revoke-tokens` | `device`, `reason` |
| `DeviceTokenProofFailed` | A token bound to a DPoP key came without a good proof from that key. That can mean someone has a copy of the token but not the key, or the application's clock is wrong. Fired at most once an hour per token | `device`, `reason` |
| `SignedInFromNewDevice` | A sign-in came from a new device or country | `reason` |
| `IdentityConfirmed` | The person [confirmed who they are](confirming-identity.md) | `method`, a `ConfirmationMethod` |
| `UserInvited` | Someone was [invited](invitations.md) | `invitedBy`, `via`, an `InvitationMethod` |
| `InvitationAccepted` | The invited person set up their account | |
| `AccountDeletionScheduled` | The person asked to [delete their account](account-deletion.md) | `deletesAt` |
| `AccountDeletionCancelled` | They kept it | |
| `ImpersonationStarted` | An administrator started [acting as the person](impersonation.md) | `impersonator` |
| `ImpersonationEnded` | The administrator switched back | `impersonator` |

Each has a `user` property with the person whose account it was.

`SignedInFromNewDevice` is fired with `sign_in_alerts` or `new_device_verification` on, whether or not the alert email goes out. `recognised_devices.alert_on_new_device` and `alert_on_new_country` switch each reason off.

`DeviceTokenIssued` and `SignedInFromNewDevice` are dispatched once the sign-in is saved. Inside a database transaction, they wait for it to commit, and a sign-in that fails part-way fires neither. The alert email waits in the same way.

## Other events

### `AccountDeleting` and `AccountDeleted`

Fired around an account's deletion at the end of its grace period. See [Tidying up](account-deletion.md#tidying-up).

### `DeviceSessionEnded`

Fired once for each device that's signed out or expires, so you can tidy up anything tied to it:

```php
<?php

declare(strict_types=1);

namespace App\Listeners;

use Haztakki\Auth\Events\DeviceSessionEnded;
use Illuminate\Support\Facades\Cache;

final class ForgetDeviceSessionData
{
    public function handle(DeviceSessionEnded $event): void
    {
        Cache::forget("device-session:{$event->deviceSession->identifier()}");
    }
}
```

`$event->reason` is a `DeviceSessionEndReason`. It's `SignedOut` when the device signed itself out, `SignedOutRemotely` when it was signed out from elsewhere, `Expired` when it outlived the session lifetime, such as in [`haztakki:auth:prune`](commands.md#haztakkiauthprune), or `AccountDeleted` when its account was deleted.

### `TokenAddressBlocked`

Fired once when one address has sent too many bad [application tokens](api-clients.md) or DPoP proofs, and its bad ones start being refused with `429`. It names no account, as a bad token belongs to none. `$event->address` is the address, or an IPv6 address's /64, and `$event->seconds` is how long the block lasts. Auth also writes a warning to your application's log. Listen for it to alert someone or to block the address further up, such as at your firewall.

### `SignOutBroadcast`

Broadcast to the person's open pages when devices are signed out, so they can reload. See [Broadcasting sign-outs](devices.md#broadcasting-sign-outs). In your application, listen for `DevicesSignedOutRemotely` instead.
