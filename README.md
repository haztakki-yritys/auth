# Auth

Auth is a frontend agnostic authentication backend for Laravel. It includes sign-in, registration, password resets, email verification, email changes, passkeys, two-factor authentication, SMS codes, device management and sign-in alerts.

You build the pages. Auth does the rest:

```php
$result = $signIn->attemptPassword($request, $email, $password, $remember);

if ($result === SignInResult::TwoFactorRequired) {
    return to_route('two-factor.challenge');
}

return redirect()->intended();
```

Every sign-in is rate limited, takes the same time whether or not the email has an account, and sends a security email when it comes from a new device. Codes only work once, even when two requests send one at the same moment.

## Installation

You can install the package via Composer:

```bash
composer require haztakki-yritys/auth
```

The package will automatically register itself.

Publish the config file:

```bash
php artisan vendor:publish --tag="haztakki-auth-config"
```

Then publish and run the migrations:

```bash
php artisan vendor:publish --tag="haztakki-auth-migrations"
php artisan migrate
```

Finally, have your user model extend the one from the package:

```php
use Haztakki\Auth\Models\User as Authenticatable;

class User extends Authenticatable
{
}
```

_Note_: the migrations add the columns the package needs to your existing `users` table, and give existing users a UUID. Columns you already have are left alone.

## Usage

Auth registers no routes. You define your own routes and pages, then call a service from each one.

### Signing in

```php
use Haztakki\Auth\Services\SignInService;

$signIn->attemptPassword($request, $email, $password, $remember);

$signIn->sendPhoneCode($phone);
$signIn->attemptPhoneCode($request, $phone, $code, $remember);

$signIn->signOut();
```

A wrong password or code throws a `ValidationException`. When two-factor authentication is on, the attempt returns `SignInResult::TwoFactorRequired`. Finish signing in with the code:

```php
$user = $signIn->challengedUser();

if ($twoFactor->verify($user, $code)) {
    $signIn->completeChallenge($user, $request);
}
```

### Registering

```php
$user = $registration->register($request->validated(), $request);
```

The new user is signed in. Laravel's `Registered` event is fired, and the verification email goes out.

### Passwords

```php
$passwords->change($user, $password);
$passwords->sendResetLink($email, $request);
$passwords->reset($credentials, $request);
```

### Profile

```php
$profile->update($user, [
    'name' => $name,
    'email' => $email,
    'phone' => $phone,
]);
```

A new email address is only applied once it's confirmed from a link sent to the current address. A new phone number is only applied once it's confirmed with an SMS code.

Once an email change is applied, the old address gets a link to undo it for seven days. Undoing puts the old address back and signs the account out everywhere. Show a page with a button at the link, and send the button to the package's controller:

```php
use Haztakki\Auth\Http\Controllers\UndoEmailChangeController;

Route::get('/email/undo/{user}', ShowUndoEmailChange::class)->middleware('signed')->name('email.change.undo');
Route::post('/email/undo/{user}', UndoEmailChangeController::class)->middleware('signed');
```

The link isn't applied by simply opening it, so a mail scanner that opens it changes nothing.

### Two-factor authentication

```php
$twoFactor->enable($user);
$twoFactor->qrCodeSvg($user);
$twoFactor->confirm($user, $code);
$twoFactor->disable($user);
```

### Devices

Add the middleware to your `web` group:

```php
$middleware->web(append: [
    \Haztakki\Auth\Http\Middleware\HandleRemoteSignOut::class,
    \Haztakki\Auth\Http\Middleware\TrackDeviceSession::class,
]);
```

Then list the signed-in devices and sign them out:

```php
$devices->active($user);
$security->signOutDevice($user, $device->identifier(), $request->session()->getId());
$security->signOutOtherDevices($user, $request->session()->getId(), SignOutReason::SignedOut);
```

### Features

Each optional feature can be switched off in the config:

```php
'features' => [
    'passkeys' => true,
    'two_factor' => true,
    'phone' => true,
    'device_sessions' => true,
    'sign_in_alerts' => true,
],
```

A switched-off feature registers nothing, and its methods throw a `FeatureDisabledException`. Its tables and columns are still migrated, so you can switch it on later without a new migration.

### Identifiers

Users, signed-in devices and passkeys appear in links, routes and broadcast channels by the identifier you choose in the config: their `id`, `uuid` or `sqid`. The numeric key always stays the internal key.

```php
'identifier' => 'sqid',
```

Use `$model->identifier()` wherever you show one, and `User::findByIdentifier($value)` to look one up. A value that can't be an identifier finds nothing.

### Customising

People are sent to the `home` route after signing in. When that depends on the person, set `home` to a class instead:

```php
use Haztakki\Auth\Contracts\Home;

class WorkspaceHome implements Home
{
    public function url(User $user): string
    {
        return route('workspaces.show', $user->currentWorkspace);
    }
}
```

Every model, table, route name, email, limit and lifetime can be changed in the config. Nothing in the package is `final`, so you can extend any class and bind your own:

```php
$this->app->bind(SignInService::class, MySignInService::class);
```

## Testing

```bash
composer test
```

## Security

If you've found a bug regarding security, please review [our security policy](../../security/policy) instead of using the issue tracker.

## License

The MIT License (MIT). Please see [License File](LICENSE.md) for more information.
