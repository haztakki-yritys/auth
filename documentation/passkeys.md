# Passkeys

- [Introduction](#introduction)
- [Customising responses](#customising-responses)

## Introduction

Auth uses [laravel/passkeys](https://github.com/laravel/passkeys) for passkeys. Follow its documentation for the browser side. Auth adds:

- **Routes that follow the feature switch.** laravel/passkeys registers its routes only when the `passkeys` [feature](configuration.md#features) is on.
- **Device tracking.** A passkey sign-in records the device and sends [sign-in alerts](emails.md#sign-in-alerts) like any other sign-in, then redirects to the intended page or your [home page](routes.md#the-home-page). JSON requests get `{"redirect": "..."}`.
- **Remember me.** A passkey sign-in with `remember` gets your default [remember me](remember-me.md) choice.
- **Security emails.** Adding or removing a passkey emails the person. Set `passkeys.notify_changes` to `false` to stop this.
- **Identifiers.** Passkeys appear in routes by your configured [identifier](identifiers.md).
- **A second factor to manage them.** Adding or removing a passkey goes through [`RequireSecondFactor`](confirming-identity.md#requiring-a-second-factor), unless you've set `management_middleware` in laravel/passkeys' configuration.

Auth's migrations create the passkeys table, so [don't publish laravel/passkeys' own](installation.md#publishing-the-configuration-and-migrations).

Phone and desktop applications sign in with passkeys, add and remove them, and confirm with them, through `ClientSignInService`, `PasskeyService`, and `IdentityConfirmationService`. To accept passkeys from an Android application, list its signing certificates in `passkeys.android_certificate_fingerprints`. See [Passkeys](api-clients.md#passkeys) in Applications and API tokens.

## Customising responses

To change what happens after a passkey sign-in, extend `Haztakki\Auth\Http\Responses\PasskeyLoginResponse` and set it as `passkeys.login_response`. Extend it rather than replacing it, because the package's response records the device, sends sign-in alerts, logs the sign-in, and cancels a pending [two-factor reset](two-factor-authentication.md#two-factor-reset).

Passkey [confirmations](confirming-identity.md) use `Haztakki\Auth\Http\Responses\PasskeyConfirmationResponse` (`passkeys.confirmation_response`). Extend it rather than replacing it, or confirmations stop being recorded.
