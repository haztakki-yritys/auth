# Profile

- [Introduction](#introduction)
- [Updating the profile](#updating-the-profile)
- [Email changes](#email-changes)
- [Reclaiming an account](#reclaiming-an-account)
- [Changes by an administrator](#changes-by-an-administrator)
    - [Changing someone's email address](#changing-someones-email-address)
    - [Giving a stolen account back](#giving-a-stolen-account-back)
- [Phone numbers](#phone-numbers)
- [Email verification](#email-verification)

## Introduction

Auth handles profile updates, with email and phone changes confirmed before they apply.

## Updating the profile

```php
use Haztakki\Auth\Rules\InternationalPhone;
use Haztakki\Auth\Rules\NotTakenByAnotherUser;

public function update(Request $request, #[CurrentUser] User $user): RedirectResponse
{
    $input = $request->validate([
        'name' => ['required', 'string', 'max:255'],
        'email' => ['required', 'string', 'email', 'max:255', new NotTakenByAnotherUser(['email'])],
        'phone' => ['nullable', new InternationalPhone, new NotTakenByAnotherUser(['phone'])],
    ]);

    $user->updateProfile($input);

    return Redirect::back()->with('status', 'Profile saved.');
}
```

The name is saved straight away. A new email address or phone number waits until it's confirmed, and sits in `pending_email` or `pending_phone` until then. Leave `phone` out when the `phone` [feature](configuration.md#features) is off.

`ProfileService` saves each change onto the user you pass it, so there's no need to refresh it. `update()`, `requestPhoneRemoval()`, and `verifyPhone()` return it, so an API can answer with it straight away:

```php
return new UserResource($profileService->update($user, $input));
```

A profile save sent before the account was [secured](devices.md#signing-devices-out), reclaimed, or given a new password changes nothing. It throws a `ValidationException` on `email`.

## Email changes

Changing the email address needs a recent [identity confirmation](confirming-identity.md), so put the profile page behind Laravel's `password.confirm` middleware. Without one, `updateProfile()` throws a `ValidationException` on `email`.

The new address gets a link to confirm the change. It lasts `email_changes.expiry_in_minutes` and opens your `email.change.confirm` [route](routes.md). Until it's followed, the current address stays in place. Following the link proves the person owns the new address, so it's applied as verified. They're then sent to your profile page with `?email_changed=1`, or with `?email_change_failed=1` when the link no longer works, another account has the address, or a different account is signed in.

The link only works when the person is signed in as the account that asked for the change. A guest is sent to sign in first, then back to the link.

A mistyped address never takes effect, because nobody follows its link. The person can cancel the change or enter the right address.

```php
$user->resendEmailChangeConfirmation();
$user->cancelEmailChange();
```

`cancelEmailChange()` returns whether there was a change to cancel, as does `cancelPhoneChange()`.

## Reclaiming an account

When an email change is applied, the old address gets a link that lasts seven days (`email_changes.reclaim_expiry_in_minutes`). An old address that was never verified gets nothing, since it may belong to someone else. Following the link:

- puts the old address back,
- replaces the password with a random one,
- cancels a pending email change or invitation,
- removes the phone number and every passkey, since both sign in without the password,
- keeps two-factor authentication if it was on before the email change, with new recovery codes, and removes it otherwise,
- signs the account out everywhere and forgets its trusted and [recognised devices](emails.md#sign-in-alerts),
- cancels a scheduled [account deletion](account-deletion.md),
- emails the address it replaced, so someone who changed their address honestly learns what happened,
- sends the person to your forgot password page with `?account_reclaimed=1`, so they can choose a new password.

The redirect may also carry one of two flags. `&two_factor_kept=1` means two-factor was kept, so show the new recovery codes once they sign in, and tell them to contact you if they didn't set two-factor up. `&two_factor_removed=1` means two-factor was removed, so ask them to set it up again. See [Messages after a redirect](routes.md#messages-after-a-redirect).

`reclaimAccount()` returns a `ReclaimResult`, which is `Reclaimed`, `ReclaimedTwoFactorKept`, `ReclaimedTwoFactorRemoved`, `AlreadyReclaimed`, or `Failed`. `reclaimed()` is `true` for the first three. The `AccountReclaimed` event lists what it `removed`, from `phone`, `passkeys`, `social_accounts`, and `two_factor`, or `recovery_codes` when they were replaced.

The link works until it expires, even after later email changes or a password change. Reclaiming cancels the links sent for those later addresses. Each address an account moves away from is held for the account until its link expires, so nobody else can register with it or change to it.

Following a link again once its address is back changes nothing, and sends the person to your home page, or the sign-in page when signed out. If the address is no longer held for the account, nothing changes and the person is sent to your sign-in page with `?account_reclaim_failed=1`.

An expired or altered link shows Laravel's 403 page, so give that page a friendly message. See [Package controllers](routes.md#package-controllers) for why this needs a page with a button.

## Changes by an administrator

`ProfileService` has two methods for an administrator to use on someone else's account. Neither asks for an identity confirmation, as an administrator can't confirm it's them for someone else, so check that whoever calls them is allowed to. Both throw a `ValidationException` on `email` when another account has the address, or is keeping it to reclaim, and return the user.

### Changing someone's email address

```php
$profileService->startEmailChange($user, $email);
```

The new address gets the same link as any other [email change](#email-changes), and the current one stays in place until it's followed. The link needs the person to sign in, as when they ask themselves. The email comes in the person's language, never the administrator's. It counts towards the `email_changes` [limit](rate-limiting.md).

The old address can then reclaim the account as usual. To prevent that, such as when the old address belongs to someone who shouldn't have it, pass `allowReclaim: false`:

```php
$profileService->startEmailChange($user, $email, allowReclaim: false);
```

Once the change is confirmed, neither the old address nor any before it can take the account back. The old address isn't told either, as that email would name the new one. The choice waits in `pending_email_reclaimable`, and the person asking for another change themselves sets it back to `true`.

### Giving a stolen account back

When someone else has taken an account and its owner can't sign in, move it to an address the owner has:

```php
$profileService->returnStolenAccount($user, $email);
```

This, all at once:

- puts the new address in place, unconfirmed,
- cancels a password reset link sent to the old address,
- stops every earlier address from reclaiming the account,
- [secures the account](devices.md#signing-devices-out), which signs it out everywhere, replaces its password, and removes its phone number, two-factor authentication, passkeys, and providers,
- emails the new address a link to choose a password, which also verifies the address.

The old address isn't told. `EmailChanged` is fired when the address is different, and `StolenAccountReturned` lists what was `removed`. The owner's current address works too, if only the password was taken.

Your `password.reset` [route](routes.md) opens the link.

## Phone numbers

A new phone number applies only once it's confirmed with a code sent to it by SMS. A number that isn't in international format throws a `ValidationException`.

Adding or replacing a number needs a recent [identity confirmation](confirming-identity.md), so put the page behind Laravel's `password.confirm` middleware. Without one, `updateProfile()` throws a `ValidationException` on `phone`.

Removing a number sends a code to the current number, and the number stays until that code is entered.

```php
$user->requestPhoneRemoval();
$user->verifyPhone($code);
$user->resendPhoneVerification();
$user->cancelPhoneChange();
```

- `requestPhoneRemoval()` starts a removal without the rest of the profile, for a "Remove number" button. It throws a `ValidationException` when there's no number to remove.
- `verifyPhone()` confirms whichever change is waiting. A wrong code throws a `ValidationException`.
- `resendPhoneVerification()` sends the code again.
- `cancelPhoneChange()` drops the change.

The new number waits in `pending_phone`, and `pending_phone_removal` is `true` while a removal waits, so you can tell which code to ask for. See [SMS](sms.md) for how codes are sent.

## Email verification

```php
$user->resendEmailVerification();
```

The link lasts `email_verification.expiry_in_minutes`, and opens your `verification.verify` [route](routes.md). Put the `RedirectIfEmailVerified` middleware on your "verify your email" page to send people who are already verified to your home page.

With the `email_verification` [feature](configuration.md#features) off, Auth sends no verification emails, and `resendEmailVerification()` throws a `FeatureDisabledException`. An address still becomes verified when its owner proves they have the mailbox by resetting their password, confirming an email change, or accepting an emailed invitation. Until then, it gets no [emailed sign-in codes](signing-in.md#with-an-emailed-code) and no [reclaim link](#reclaiming-an-account), and its first password reset removes anything added to the account before it, such as a phone number or passkey.
