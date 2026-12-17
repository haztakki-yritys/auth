# Rate limiting

- [Introduction](#introduction)
- [Limits](#limits)
- [Changing limits](#changing-limits)
- [Turning off rate limiting](#turning-off-rate-limiting)

## Introduction

Sign-ins, codes, links, and SMS messages are rate limited inside the package, so your application can't forget one. Going over a limit throws a `ValidationException` saying how many seconds to wait.

## Limits

| Limiter | Counts | Default |
|---|---|---|
| `sign_in` | Password attempts, per email address and IP address | 5 a minute |
| `sign_in_account` | Password attempts per email address, from any IP address | 20 every 10 minutes |
| `two_factor` | Two-factor and recovery codes, per account and IP address | 5 a minute |
| `two_factor_account` | Two-factor and recovery codes, per account | 20 a minute |
| `two_factor_account_daily` | Two-factor and recovery codes, per account | 50 a day |
| `one_time_code_requests` | Requests for sign-in codes by SMS or email, per IP address | 3 a minute |
| `one_time_code_checks` | Guesses at any code, per number or address and IP address | 5 a minute |
| `phone_confirmations` | Codes to confirm or remove a phone number, per account | 3 a minute |
| `phone_confirmations_daily` | Codes to confirm or remove a phone number, per account | 10 a day |
| `sms_per_number` | SMS messages, per number and kind of message | 10 a day |
| `sms_per_ip` | SMS codes and SMS invitations, per IP address, whichever numbers they're for | 50 a day |
| `password_reset_links` | Reset link requests, per IP address | 3 a minute |
| `password_resets` | Attempts to reset a password with a token, per IP address | 5 a minute |
| `email_changes` | Email changes and resent confirmation links, per account | 3 a minute |
| `email_verifications` | Verification emails, per account | 3 a minute |
| `identity_confirmations` | [Confirming identity](confirming-identity.md), per account | 5 a minute |
| `identity_confirmations_daily` | Failed attempts at confirming identity, per account | 50 a day |
| `email_codes_per_address` | Emailed codes, per address and kind of code | 10 a day |
| `tokens` | Bad [application tokens](api-clients.md) and DPoP proofs, per IP address. A block fires [`TokenAddressBlocked`](events.md#tokenaddressblocked) | 30 a minute |
| `two_factor_reset` | [Two-factor reset](two-factor-authentication.md#two-factor-reset) requests, per account | 3 an hour |
| `invitations` | [Invitations](invitations.md) sent or resent, per invited person | 5 an hour |

IPv6 addresses are counted by their /64 network, since one connection is usually given a whole /64.

Daily limits on codes count each kind separately, such as sign-in codes and new device check codes, so someone asking for sign-in codes for someone else's address can't use up the codes that person needs.

> [!NOTE]
> Some limits count attempts from anywhere, so a stranger can temporarily lock an account's password or two-factor attempts, or use up its sign-in codes for the day. A correct password clears the `sign_in_account` count. Password resets, passkeys, and trusted devices still work.

## Changing limits

Change a limit in the `throttle` configuration. Each limit is counted over `decay_in_seconds`:

```php
'throttle' => [
    'limiters' => [
        'sign_in' => [
            'max_attempts' => 10,
            'decay_in_seconds' => 60,
        ],
    ],
],
```

## Turning off rate limiting

If your application limits these itself, switch all of them off:

```php
'throttle' => [
    'enabled' => false,
],
```

This doesn't switch off the wait between codes sent to the same number or address (`one_time_codes.resend_wait_in_seconds`), which still throws a `CodeRecentlySentException`.
