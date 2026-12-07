# Changelog

All notable changes to this package are listed here. Versions before 1.0 may include breaking changes.

## 0.2 (2026-12-07)

### Added

- A security log of sign-ins, failed attempts and every security change, with events for each one.
- Signing in with a code sent by email.
- New device checks, which ask a device the account hasn't used before for an emailed code.
- Trusted devices, so a person can skip the two-factor code on a device for a while.
- Identity confirmation with a password, a two-factor code, a recovery code or a passkey, and the `RequireSecondFactor` middleware for actions that need more than a password.
- Invitations by email or SMS.
- Account deletion after a grace period.
- Two-factor reset, so someone who has lost their authenticator app and recovery codes can turn two-factor off. It takes their password, a 72 hour wait they can cancel by email, and then a link sent to their inbox. It's off by default.
- An `email_verification` feature, so an app can stop Auth sending verification emails. Addresses are still verified by a password reset, a confirmed email change or an accepted invitation.
- Impersonation.
- Remember me choices, such as a day or a week, enforced by the server.
- `TwoFactorService::forceDisable()` for support staff.
- `haztakki:auth:prune` and `haztakki:auth:delete-accounts` commands.
- Testing helpers in `InteractsWithAuth`.
- A `sign_in.cache_prefix` setting for the cache key that the sign-in timebox keeps its dummy password hash under.

### Changed

- Settings with a unit now say it in their name, such as `email_changes.expiry_in_minutes`.
- Environment variables now start with `HAZTAKKI_AUTH_`.
- The `identifier` setting takes a class, including one you write, in place of `id`, `uuid` or `sqid`.
- red-explosion/laravel-sqids is no longer required, only suggested. Install it yourself to use `SqidIdentifier`.
- A published config takes the package's defaults for settings it doesn't have.
- Undoing an email change is now reclaiming the account, with new names for its controller, route, method and query parameters.
- `PasswordService::reset()` and `RegistrationService::register()` take the remember me choice before the request, like every other way of signing in.
- `completeChallenge()` and `challengedUser()` are now `completeTwoFactorChallenge()` and `twoFactorChallengedUser()`.
- `SignInService::signIn()` is now `signInWithoutChallenge()`.
- `SignInResult` has a new case, `DeviceVerificationRequired`, so a `match` that lists every case needs it.
- `ProfileService::confirmEmail()` is now `confirmEmailChange()`.
- `Contracts\Home` is now `Contracts\RedirectAfterSignIn`.
- `DeviceSessionsEnding` is now `DeviceSessionEnded`, fired once for each session. `SessionsSignedOut` is now `SignOutBroadcast`.
- `OneTimeCodePurpose::Login` is now `SmsSignIn`, and there are new cases, `EmailSignIn` and `NewDevice`.
- `SignOutReason::EmailChangeUndone` is now `AccountReclaimed`, and `EmailChanged::$undoUrl` is now `$reclaimUrl`.
- The `PasskeyChanged` constructor takes the change before the name, and `ConfirmEmailChange` takes the confirmation URL as well as the address.
- `PasswordService::sendResetLink()` returns nothing instead of the broker's status.
- laravel/passkeys' management routes are behind `RequireSecondFactor` unless you've set their middleware yourself.
- `email_sign_in`, `security_log`, `invitations` and `account_deletion` are on by default, so they switch on for a published 0.1 config.
- Email addresses are stored and looked up in lowercase.
- Auth's models hide sensitive columns, such as `session_id` and `credential`, from arrays and JSON.
- Turning off two-factor authentication needs a second factor, and setting it up needs a recent identity confirmation. Recovery codes are made when two-factor is confirmed.
- Adding or replacing a phone number needs a recent identity confirmation.
- Changing the email address needs a recent identity confirmation. The confirmation link goes to the new address, which is verified once it's followed.
- Reading or regenerating recovery codes needs a second factor, and a two-factor secret is only shown during setup.
- Route settings are named after their routes, such as `routes.email_change_confirm`.
- `NotTakenByAnotherUser` says "That email address already has an account." or "That phone number is already in use." instead of Laravel's `validation.unique`, and counts addresses held for a reclaim link.
- `cancelEmailChange()` and `cancelPhoneChange()` return whether there was a change to cancel.
- Auth's own emails and SMS are queued encrypted, and only after the surrounding transaction commits.
- The migrations are merged into one set. They add Auth's columns and create its tables without checking what's already there, and rolling back removes all of them. Edit the published migrations if your app already has some of them.
- The migrations no longer add a `uuid` column to `users`. Users only get a UUID with `UuidIdentifier`, and the app adds that column itself.
- Foreign keys to users are created with `foreignIdFor()`, so they match the user model's key type.
- `AccountSecurityService::secureAccount()` signs every device out first. It also revokes an invitation, forgets trusted and recognised devices, cancels a scheduled deletion and returns what it removed. Its `$reason`, like that of `signOutEverywhere()`, defaults to `SignOutReason::SignedOut`.
- `signOutDevice()` takes a `DeviceSession` as well as an identifier and returns whether it signed a device out. The service's session ID argument is optional.
- Sign-in methods take the name of a remember me choice as well as `true` or `false`, and `beginSignIn()` takes an optional `FirstFactor`.
- `DeviceSessionService::refreshAfterSeconds()` is now `refreshIntervalInSeconds()`.
- `UnrecognisedSignIn`'s `$ip` may be `null`, and `HasSubject::subject()` no longer takes replacements.
- `AuthEmailService`, `OneTimeCodeService`, `ThrottleService` and `Support\PhoneNumber` are internal, and `OneTimeCodeService::sendLogin()` and `verify()` are now `sendSmsSignInCode()` and `verifySms()`.
- Most services take more dependencies, so check the constructor of any you extend.

### Removed

- `SmsService`. Bind `Contracts\SmsTransport` instead.
- `CountryService::countryCodeOrFallback()` and the `countries.fallback` setting.
- The `sqid` model attribute and `keyFromSqid()`. Use `identifier()` and `findByIdentifier()`.
- `HasConfiguredIdentifier::identifierName()`.
- The `HasSqids` trait and `RecognisedDeviceFactory`.

### Security

- Sign-in, two-factor and code limits per account as well as per IP address, with IPv6 addresses counted by their /64.
- An unknown address gets the same answer and takes the same time as a known one when signing in or resetting a password.
- A password reset by email can't be used to turn off two-factor authentication.
- One-time codes, recovery codes and links work once, even when two requests arrive together.
- Reclaiming an account signs out every other device before anything else, and runs in one locked transaction, so a request already in flight can't undo it.
- An old address that was never verified gets no reclaim link, since it may belong to someone else.
- A password reset for an address nobody had verified verifies it and removes the phone number, two-factor authentication and passkeys someone may have added before the owner signed up.
- Links in Auth's emails are built from `app.url`, so a forged `Host` header can't point them elsewhere.
- Scheduled deletion checks each account again, with its row locked, just before deleting it, so a cancellation made while the command runs is kept. An account that fails to delete is rolled back and reported, and the rest are still deleted.

## 0.1

- First release.
