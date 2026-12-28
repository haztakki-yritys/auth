# Changelog

All notable changes to this package are listed here. Versions before 1.0 may include breaking changes.

## 0.8 (2026-12-28)

### Added

- [ULID keys](documentation/identifiers.md#ulid-keys). `HasUlidKey`, in `Haztakki\Auth\Models\Concerns`, gives a model a ULID for its `id`, and `KeyIdentifier` finds ULID and UUID keys in either case.
- `models.reclaimable_email`, and the `ReclaimableEmail` model for the addresses kept for a reclaim, so that table can have ULID keys too.
- `sign_in.counts_as_confirmation`, off by default. With it on, an application that signs in with a two-factor code, a recovery code, or a passkey has [confirmed it's them](documentation/confirming-identity.md#when-signing-in-counts) already.
- `ProfileService::startEmailChange()` [changes someone's email address](documentation/profile.md#changing-someones-email-address) for an administrator, with a choice of whether earlier addresses can take the account back.
- `ProfileService::returnStolenAccount()` [gives a stolen account back](documentation/profile.md#giving-a-stolen-account-back) to its owner, and fires `StolenAccountReturned`.
- [Impersonating in an application](documentation/impersonation.md#impersonating-in-an-application). `ImpersonationService::prepareForClient()` gives an administrator a handover that works once, and `startForClient()` swaps it for a short-lived token. `isImpersonating()`, `impersonator()`, and `stop()` work with that token, and the security log names the administrator.
- `RefuseWhileImpersonating`, a middleware for [what an administrator must not do](documentation/impersonation.md#refusing-what-an-administrator-must-not-do) as someone else.
- `SecurityLogService::actingAs()` names [whoever changed an account for its owner](documentation/security-log.md#changes-made-by-someone-else), in a new `actor_id` column, with `SecurityEvent::actor()` and `wasMadeBySomeoneElse()`.
- `PasswordService::sendResetLinkTo()` [sends a reset link for an administrator](documentation/passwords.md#sending-one-for-someone-else), and says whether it was sent.
- `RequireSecondFactor::using()`, with `requiresTwoFactor` to [turn away accounts without two-factor](documentation/confirming-identity.md#requiring-two-factor-authentication), and `allowsTrustedDevice` to refuse a trusted device.
- `trusted_devices.counts_as_second_factor`, off by default. With it on, a password is enough on a [trusted device](documentation/confirming-identity.md#counting-a-trusted-device) wherever a second factor is asked for.
- `IdentityConfirmationService::needsSecondFactor()` says whether `RequireSecondFactor` asks for a second factor or a password.
- Accounts without an email address, for an application that makes the `email` column nullable. They can be given one, change their profile, use two-factor authentication and passkeys, and be deleted. A new device check is skipped for them, as there's nowhere to send the code. `User::hasEmail()` says whether there is one.

### Changed

- **Breaking.** `AuthConfiguration` is `AuthConfig` again, as it was before 0.7. There's no alias.
- Changing or resetting a password, saving a profile, and adding a passkey or provider are refused when the account was secured or its password changed after the request loaded it. They throw a `ValidationException`, "Your account has just changed. Please try again."
- `ProfileService::sendEmailChangeConfirmation()` takes a third `?string $locale` argument, for a subclass that overrides it.
- `AuthenticationEventService` takes a `SignOutNoticeService` as its last constructor argument, and `TokenAuthenticationService` an `ImpersonationService`.
- `TrustedDeviceService::isTrusted()` answers for an application's token too, where it was always `false`.
- `isConfirmedWithSecondFactor()` takes a second `bool $allowsTrustedDevice` argument, for a subclass that overrides it, and `RequireSecondFactor::handle()` takes its options last.
- `EmailChanged::$oldEmail`, on the event and the notification, and `AccountDeleted::$email` can be `null`.
- `SecurityLogService::record()` takes a fourth `?User $impersonator` argument, for a subclass that overrides it.

### Fixed

- An application can finish setting up two-factor authentication. Its setup was kept in the session, which an application doesn't have, so every code was refused.
- Emails to an address that isn't the account's own, such as the link to a new address, are in the account's language.
- Changing the password after resetting it by email no longer lets an account with two-factor on start a [two-factor reset](documentation/two-factor-authentication.md#two-factor-reset). Only a two-factor code, a recovery code, or a passkey does.
- When `guard` isn't the default guard, the login page says why a device was signed out from elsewhere, and a device is signed out however many times its session's ID changes in the meantime.
- `vendor:publish` offers only the migrations your application doesn't have yet, whatever date its own copies were given. It used to publish the older ones a second time.
- A passkey for an account without an email address is labelled with the person's name on their device, rather than their `id`.
- An application's own version of `DeviceSession`, `OneTimeCode`, or `Passkey` keeps the package's factory in tests.

### Upgrading

Publish and run the eight new migrations, which add `pending_email_reclaimable` to `users`, `two_factor_setup`, `two_factor_setup_at`, `impersonator_id`, `impersonator_device_id`, `trusted_until`, and `trust_signature` to `device_sessions`, and `actor_id` to `security_events`:

```bash
php artisan vendor:publish --tag=haztakki-auth-migrations
php artisan migrate
```

Change `AuthConfiguration` to `AuthConfig` wherever your application uses it, including in the migrations you published from 0.7. Migrations published before 0.7 already use `AuthConfig`. Remove any alias you added from `AuthConfig` to `AuthConfiguration`, as it points to a class that's gone.

A subclass of `ProfileService` with its own `startEmailChange()` or `returnStolenAccount()` must match the new methods, or be removed.

## 0.7 (2026-12-24)

### Added

- `mail.time_format` and `mail.date_format`, the formats [emails](documentation/emails.md#times-in-emails) write times and dates in, for Carbon's `isoFormat()`. They default to `LLLL z` and `LL`.
- `HasTimezonePreference`, in `Haztakki\Auth\Contracts`. A user model that implements it has [times in emails](documentation/emails.md#times-in-emails) shown in the zone its `preferredTimezone()` returns, before `mail.timezone`.
- [Signing in with a provider](documentation/social-sign-in.md), such as Apple, Google, or one you write, behind the `social_sign_in` feature, which is off. Providers implement the `SocialProvider` contract and are registered under `social.providers`, or with `SocialProviderFactory::extend()`. `SocialSignInService` signs a browser in from the provider's callback, and `ClientSignInService::attemptSocial()` signs an application in with a token from the device's own sign-in sheet. Two-factor, new device checks, sign-in alerts, devices, and the security log all apply.
- `SocialiteProvider`, which turns any Socialite driver into a provider. Install `laravel/socialite` to use it.
- `SocialAccountService` adds, removes, and lists an account's providers, kept in a new `social_accounts` table as `SocialAccount` models. `User::socialAccounts()` is the relation. Adding and removing fire `SocialAccountLinked` and `SocialAccountUnlinked`.
- `IdentityConfirmationService::confirmSocial()` and `ConfirmationMethod::Social`, for confirming it's them with a provider on their account.
- `FirstFactor::Social` and `FirstFactor::SocialWithVerifiedEmail`. Only the second, a provider that verified the account's own address, skips the new device check.
- `User::hasPassword()`.
- `FakeSocialProvider`, a testing helper that signs in as the identity you choose.

### Changed

- Emails write times and dates in their own language, the recipient's when the user model implements `HasLocalePreference`, with that language's order and month names, instead of always in English. Any language Carbon knows works. Carbon writes `en` as American English, such as "Thursday, December 24, 2026 4:30 PM UTC", so use the `en_GB` locale for British English.
- The `users` table's `password` column allows `null`, for accounts made by a provider.
- A `signed_in` entry in the security log has the `provider` that signed the person in, and a sign-in alert names it. `UnrecognisedSignIn` takes it as a last `?string $provider` argument.
- Reclaiming an account removes its providers, and lists `social_accounts` in what it `removed`.
- The package's copy, in emails, SMS messages, form errors, and JSON answers, is in its own [language files](documentation/customising.md#language-files) under the `haztakki-auth` namespace, read by keys such as `haztakki-auth::emails.invitation.subject`, instead of English JSON keys. Publish them with the `haztakki-auth-lang` tag to translate them or change their English. The English is British English, and shows whether the locale is `en`, `en_GB`, or `en_US`.

## 0.6 (2026-12-22)

### Added

- `PasskeyCredential::registrationRules()` and `assertionRules()` describe a passkey's response field by field, as WebAuthn's JSON has it, so a generator such as Scramble documents `credential` as an object. They replace `PasskeyCredential::rules()`.
- `TooManyAttemptsException`, thrown when a [rate limit](documentation/rate-limiting.md#answering-applications) refuses an attempt. It's a `ValidationException`, and holds the wait as `$retryAfter`.

### Changed

- A request answered with JSON that goes over a rate limit gets a `429` with a `Retry-After` header and a `code`, `too_many_attempts` or `code_recently_sent`, instead of a `422`. That's any request your exception handler renders as JSON, `shouldRenderJsonWhen()` included. A form still shows the message like any other error.
- `CodeRecentlySentException` is a `TooManyAttemptsException`, and its message counts the seconds left to wait instead of the whole wait.

## 0.5 (2026-12-21)

### Added

- [Passkeys for applications](documentation/api-clients.md#passkeys). `ClientSignInService::passkeyOptions()` and `attemptPasskey()` sign an application in with a passkey for a token. `PasskeyService` adds and removes an application's passkeys, and `IdentityConfirmationService::passkeyOptions()` and `confirmPasskey()` confirm it's them with one.
- `passkeys.android_certificate_fingerprints` (`HAZTAKKI_AUTH_PASSKEY_ANDROID_FINGERPRINTS`). Each Android signing certificate listed adds its `android:apk-key-hash:` origin to laravel/passkeys' `allowed_origins`, so Credential Manager's passkeys are accepted. `AndroidOrigin::fromFingerprint()` makes the origin.
- `PasskeyOptions`, the two steps' shared answer, and `PasskeyCredential::rules()` for validating Credential Manager's response.
- `TwoFactorResetService::requestForClient()`, `sendCompletionLinkForClient()`, and `canRequestForClient()`, so an application at the two-factor step can [start a two-factor reset](documentation/two-factor-authentication.md#from-an-application).
- `FakePasskey`, a testing helper that answers passkey options with real WebAuthn responses.
- `guard` (`HAZTAKKI_AUTH_GUARD`) and `password_broker` (`HAZTAKKI_AUTH_PASSWORD_BROKER`), for an application whose default guard is for someone else. People sign in, are read, and are signed out on that guard, and reset their passwords with that broker, which defaults to one for the guard's provider. With no `models.user`, the user model comes from that provider too. Signing out, on this device or another, keeps what the default guard holds in the shared session. See [Guard](documentation/configuration.md#guard).

### Changed

- SMS messages are written in the recipient's language when the user model implements `HasLocalePreference`. An invitation to someone without one, by SMS or email, comes in `app.locale`, never the inviter's language.
- `ProfileService::update()`, `requestPhoneRemoval()`, and `verifyPhone()` return the user they changed instead of nothing.
- Counted strings have a singular and a plural form, read with `Lang::choice()` and `:count`, so a count of 1 no longer reads "1 seconds". This changes five translation keys:
  - `Please wait :count second before asking for another code.|Please wait :count seconds before asking for another code.`
  - `Too many attempts. Please try again in :count second.|Too many attempts. Please try again in :count seconds.`
  - `Too many attempts. Please try again in :count second, or reset your password.|Too many attempts. Please try again in :count seconds, or reset your password.`
  - `Your code is :code. It lasts :count minute.|Your code is :code. It lasts :count minutes.`
  - `The link lasts :count day.|The link lasts :count days.`
- The identity confirmation message, `Confirm it's you with a code from your authenticator app, a recovery code, or a passkey first.`, has a comma before the last item of its list.
- The migrations make one change each. The two that added several columns, to `users` and to `device_sessions`, are now one migration for each column. The rest lay out their columns in groups, and none has a `down()`.

## 0.4 (2026-12-17)

### Added

- `UlidIdentifier`, in `Haztakki\Auth\Identifiers`.
- `ColumnIdentifier`, a base class for an identifier stored in a column of its own. `UlidIdentifier` and `UuidIdentifier` extend it. See [Writing your own identifier](documentation/identifiers.md#writing-your-own-identifier).
- `assign()` on the `Identifier` contract. It runs as a user, device, or passkey is created, so any identifier can fill in its own column.
- Creating a user, device, or passkey when its table has no column for the configured identifier throws a `LogicException` that names the column, rather than a database error.

### Changed

- Users, devices, and passkeys are named by a ULID by default, stored in a `ulid` column, rather than by their `id`. Your `users` table needs the column. See [Your users table](documentation/identifiers.md#your-users-table).
- The `device_sessions` and `passkeys` migrations add only the column the configured identifier stores, such as `ulid` or `uuid`, in place of a fixed `uuid` column. With `KeyIdentifier` or `SqidIdentifier`, they add no identifier column.
- Devices and passkeys no longer get a UUID unless `UuidIdentifier` is configured.
- `UuidIdentifier` now extends `ColumnIdentifier`. It stores a UUID it is given in lower case.

### Removed

- The protected `generatesUuid()` method on `HasConfiguredIdentifier` and `User`. The configured identifier's `assign()` fills in its column instead.

### Fixed

- A UUID is found whatever its case. Before, an upper-case UUID found nothing on SQLite.

### Upgrading

1. If you never set `identifier`, set it to `KeyIdentifier::class` in `config/haztakki-auth.php` to keep your links as they are. To move to ULIDs, follow [Switching after you've migrated](documentation/identifiers.md#switching-after-youve-migrated). Either way, links already sent with the old identifier stop working once it changes.
2. Tables made by 0.3 or earlier have a required `uuid` column on `device_sessions` and `passkeys`. If you use `UuidIdentifier`, keep it. Otherwise, drop it in a migration of your own, or new devices and passkeys fail to save:

   ```php
   foreach (['device_sessions', 'passkeys'] as $table) {
       Schema::table($table, function (Blueprint $table): void {
           $table->dropUnique(['uuid']);
           $table->dropColumn('uuid');
       });
   }
   ```

3. A custom identifier must add an `assign()` method. Extend `ColumnIdentifier` if it is stored in a column, or leave `assign()` empty if there's nothing to store.
4. If you've extended `User` and overridden `generatesUuid()`, remove it.

## 0.3 (2026-12-17)

### Added

- [Applications and API tokens](documentation/api-clients.md). Phone and desktop applications sign in with the same checks as a browser, including two-factor and new device checks, and get a token. Each token is a device in the person's devices list. Behind the new `api_tokens` feature, on by default.
- A `haztakki-token` guard driver, and `RequireAbility` middleware for token abilities.
- Tokens are bound to a key on the device with DPoP (RFC 9449), required by default (`tokens.dpop`).
- Tokens are stored as a keyed hash under their own key, `HAZTAKKI_AUTH_TOKEN_KEY`, which can be replaced with `HAZTAKKI_AUTH_PREVIOUS_TOKEN_KEYS`.
- Tokens stop working after 90 days unused (`tokens.idle_expiry_in_days`), and can have a longest lifetime (`tokens.max_lifetime_in_days`).
- `SignInService::forClient()`, with client versions of the password, SMS code, emailed code, two-factor, and new device steps, and `registerForClient()`, `resetForClient()`, and `acceptForClient()`.
- Device keys and trust keys, so an application is recognised, and can be trusted to skip two-factor, without cookies.
- `haztakki:auth:revoke-tokens`, `haztakki:auth:token-key`, and `haztakki:auth:token-key:status` commands. `haztakki:auth:prune` removes expired tokens.
- `DeviceTokenIssued` and `DeviceTokenRevoked` events, logged in the security log.
- A `tokens` rate limiter for bad tokens and proofs, and `sign_in.challenge_max_attempts` for codes tried against one application sign-in.
- `DeviceName::for()`, which names applications as well as browsers.
- `DeviceSessionService::revoke()`, which ends one device of either kind, even with `device_sessions` off, and returns whether it was still there.
- Testing helpers `actingAsDevice()`, `signInWithClient()`, `fakeClient()`, `assertTokenRevoked()`, and `assertTokenActive()`, and `DpopKey` for making proofs. `actingAsDevice()` sends each request as an application would, over HTTPS with a real token and a new DPoP proof, so it goes through every token check.
- `TrustedDeviceService::renewedTrustKey()`. An application that changes its own password, turns two-factor on again, or signs other devices out, keeps its trust, as the browser does. When it sends its `trust_key` with that request, it gets a replacement that ends when the old one would have and works only with the same DPoP key.
- A `TokenAddressBlocked` event and a log warning, once, when an address starts being refused for sending too many bad tokens or proofs.
- A `device_token_proof_failed` security log entry (`DeviceTokenProofFailed` event) when a token bound to a DPoP key arrives without a good proof from that key, at most once an hour per token.

### Changed

- Identity confirmation made in an application is kept on its token, and counts for that application only.
- `RequireSecondFactor` answers JSON requests, and every application, with `"code": "identity_confirmation_required"` and the `method` it needs.
- Impersonation can't start from a request made with a token, and an application can't sign in while impersonating.
- `AccountSecurityService::passwordChanged()`, `signOutDevice()`, and `signOutOtherDevices()` take the current `DeviceSession`, or `null`, instead of a session ID.
- `DeviceSessionService::otherDevice()` and `others()` take a `DeviceSession` instead of a session ID, and `current()` no longer takes one.
- A password reset signs every other device out before it signs the person in, so a failure while signing in can't leave them signed in.
- `DeviceSessionEnded` fires once per device, even when two requests end it, and still fires for every device of a deleted account.
- `DeviceSession` allows mass assignment of `client_name`, `client_platform`, `client_version`, and `device_name`. The token's own columns can only be set with `forceFill()`.
- `RequireSecondFactor` answers every request made with a token with JSON, even without `Accept: application/json`.
- The test suite runs SQLite with foreign keys on, as every real database does.
- A `null` `tokens.idle_expiry_in_days` means tokens never end by going unused.
- `DpopException` is never reported, as anyone can send a bad proof.
- Password, reset, and registration arguments are hidden from stack traces with `#[SensitiveParameter]`.
- `DeviceTokenIssued` and `SignedInFromNewDevice` are dispatched after the database transaction commits, and the new device alert email waits for it too, so a sign-in that fails part-way fires no events and sends no email.
- A browser sign-in re-checks the password under a row lock as it finishes, as an application's does, so a password reset in another request can't leave a session behind. A browser sign-in that fails part-way is undone, so no one is left signed in without a record of it.

### Upgrading

1. Publish and run the new migration. It makes `device_sessions.session_id` nullable and adds the token columns:

   ```shell
   php artisan vendor:publish --tag=haztakki-auth-migrations
   php artisan migrate
   ```

2. If your code calls the `AccountSecurityService` or `DeviceSessionService` methods above, pass a device instead of a session ID. `$user->currentDevice()` gives the current one.
3. To let applications sign in, set `HAZTAKKI_AUTH_TOKEN_KEY` (made with `haztakki:auth:token-key`) and add a `haztakki-token` guard. See [Applications and API tokens](documentation/api-clients.md#setting-up). Without a key, browsers work as before and applications are refused.
4. `api_tokens` is on even in a published configuration. If you don't want applications at all, switch it off. A token guard left in `config/auth.php` then finds no user.
5. If you've extended Auth's classes, check the methods that changed: `DeviceSessionService::destroyAndEnd()` and `endAll()` now return how many devices ended, instead of nothing, and these protected methods are new, so a subclass with a method of the same name needs renaming: `SignInService::signOutToken()` and `routeUsesTokenGuard()`, `DeviceSessionService::whereExpired()` and `tokenIdleBefore()`, `ThrottleService::count()`, and `DeviceSession::can()`. Also check these protected methods: `PasswordService::completeReset()` now takes the user and password and returns nothing, `reset()` no longer calls `passwordChanged()` itself, as `resetPassword()` does it first, `AccountSecurityService::signOutSession()` is now `signOutDeviceRow()` and takes a `DeviceSession`, `endOtherSessions()` takes the current `DeviceSession`, and `InvitationService::accept()` now calls `acceptInvitation()`.
6. A `DeviceSession` now has either a `session_id` or a `token_hash`, never both or neither, and saving one that breaks this throws a `LogicException`. Code that creates device rows or expects `session_id` to be set needs to allow for applications.
7. On a request made with a token, `$user->currentDevice()` is the token's device, and `SignInService::signOut()` on a token guard's route revokes the token.
8. Use a shared cache store that supports atomic `add`, and trust your proxies and hosts, before letting applications sign in. See [Applications and API tokens](documentation/api-clients.md#setting-up).
9. Run the migration even with `api_tokens` off. A password change, reset, or lock-down removes any token rows, so it needs the new columns.
10. Auth now requires PHP's `openssl` extension, for DPoP proofs and trust keys. Composer refuses to install without it.

## 0.2 (2026-12-07)

### Added

- A security log of sign-ins, failed attempts, and every security change, with events for each one.
- Signing in with a code sent by email.
- New device checks, which ask a device the account hasn't used before for an emailed code.
- Trusted devices, so a person can skip the two-factor code on a device for a while.
- Identity confirmation with a password, a two-factor code, a recovery code, or a passkey, and the `RequireSecondFactor` middleware for actions that need more than a password.
- Invitations by email or SMS.
- Account deletion after a grace period.
- Two-factor reset, so someone who has lost their authenticator app and recovery codes can turn two-factor off. It takes their password, a 72 hour wait they can cancel by email, and then a link sent to their inbox. It's off by default.
- An `email_verification` feature, so an application can stop Auth sending verification emails. Addresses are still verified by a password reset, a confirmed email change, or an accepted invitation.
- Impersonation.
- Remember me choices, such as a day or a week, enforced by the server.
- `TwoFactorService::forceDisable()` for support staff.
- `haztakki:auth:prune` and `haztakki:auth:delete-accounts` commands.
- Testing helpers in `InteractsWithAuth`.
- A `sign_in.cache_prefix` setting for the cache key that the sign-in timebox keeps its dummy password hash under.

### Changed

- Settings with a unit now say it in their name, such as `email_changes.expiry_in_minutes`.
- Environment variables now start with `HAZTAKKI_AUTH_`.
- The `identifier` setting takes a class, including one you write, in place of `id`, `uuid`, or `sqid`.
- red-explosion/laravel-sqids is no longer required, only suggested. Install it yourself to use `SqidIdentifier`.
- A published configuration takes the package's defaults for settings it doesn't have.
- Undoing an email change is now reclaiming the account, with new names for its controller, route, method, and query parameters.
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
- `email_sign_in`, `security_log`, `invitations`, and `account_deletion` are on by default, so they switch on for a published 0.1 configuration.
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
- The migrations are merged into one set. They add Auth's columns and create its tables without checking what's already there, and rolling back removes all of them. Edit the published migrations if your application already has some of them.
- The migrations no longer add a `uuid` column to `users`. Users only get a UUID with `UuidIdentifier`, and the application adds that column itself.
- Foreign keys to users are created with `foreignIdFor()`, so they match the user model's key type.
- `AccountSecurityService::secureAccount()` signs every device out first. It also revokes an invitation, forgets trusted and recognised devices, cancels a scheduled deletion, and returns what it removed. Its `$reason`, like that of `signOutEverywhere()`, defaults to `SignOutReason::SignedOut`.
- `signOutDevice()` takes a `DeviceSession` as well as an identifier and returns whether it signed a device out. The service's session ID argument is optional.
- Sign-in methods take the name of a remember me choice as well as `true` or `false`, and `beginSignIn()` takes an optional `FirstFactor`.
- `DeviceSessionService::refreshAfterSeconds()` is now `refreshIntervalInSeconds()`.
- `UnrecognisedSignIn`'s `$ip` may be `null`, and `HasSubject::subject()` no longer takes replacements.
- `AuthEmailService`, `OneTimeCodeService`, `ThrottleService`, and `Support\PhoneNumber` are internal, and `OneTimeCodeService::sendLogin()` and `verify()` are now `sendSmsSignInCode()` and `verifySms()`.
- Most services take more dependencies, so check the constructor of any you extend.

### Removed

- `SmsService`. Bind `Contracts\SmsTransport` instead.
- `CountryService::countryCodeOrFallback()` and the `countries.fallback` setting.
- The `sqid` model attribute and `keyFromSqid()`. Use `identifier()` and `findByIdentifier()`.
- `HasConfiguredIdentifier::identifierName()`.
- The `HasSqids` trait and `RecognisedDeviceFactory`.

### Security

- Sign-in, two-factor, and code limits per account as well as per IP address, with IPv6 addresses counted by their /64.
- An unknown address gets the same answer and takes the same time as a known one when signing in or resetting a password.
- A password reset by email can't be used to turn off two-factor authentication.
- One-time codes, recovery codes, and links work once, even when two requests arrive together.
- Reclaiming an account signs out every other device before anything else, and runs in one locked transaction, so a request already in flight can't undo it.
- An old address that was never verified gets no reclaim link, since it may belong to someone else.
- A password reset for an address nobody had verified verifies it and removes the phone number, two-factor authentication, and passkeys someone may have added before the owner signed up.
- Links in Auth's emails are built from `app.url`, so a forged `Host` header can't point them elsewhere.
- Scheduled deletion checks each account again, with its row locked, just before deleting it, so a cancellation made while the command runs is kept. An account that fails to delete is rolled back and reported, and the rest are still deleted.

## 0.1

- First release.
