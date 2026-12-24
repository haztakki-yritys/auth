# Impersonation

- [Introduction](#introduction)
- [Starting and stopping](#starting-and-stopping)
- [Showing it in your application](#showing-it-in-your-application)
- [What changes while impersonating](#what-changes-while-impersonating)

## Introduction

Impersonation lets an administrator act as someone else, to see what they see, then switch back.

It's off by default. Switch it on in the configuration:

```php
'features' => [
    'impersonation' => true,
],
```

Impersonation needs the `HandleRemoteSignOut` [middleware](devices.md#setting-up) in your `web` group, even with the `device_sessions` feature off. It signs the device out if the administrator's account is deleted or their password changes.

## Starting and stopping

Who may impersonate whom is for your application to decide, with a gate or policy. For example, define an `impersonate` gate in a service provider's `boot()` method:

```php
use App\Models\User;
use Illuminate\Support\Facades\Gate;

Gate::define('impersonate', fn (User $administrator, User $user): bool => $administrator->isAdministrator());
```

Then check it on the route with the `can` middleware, and start from the controller:

```php
Route::post('/administration/users/{user}/impersonation', [ImpersonationController::class, 'store'])
    ->can('impersonate', 'user');
```

```php
use Haztakki\Auth\Services\ImpersonationService;

public function store(#[CurrentUser] User $administrator, User $user, ImpersonationService $impersonationService): RedirectResponse
{
    $impersonationService->start($administrator, $user);

    return Redirect::route('dashboard');
}

public function destroy(ImpersonationService $impersonationService): RedirectResponse
{
    $impersonationService->stop();

    return Redirect::route('administration.users.index');
}
```

Nobody can impersonate themselves, or start a second impersonation without stopping the first. Either throws a `Haztakki\Auth\Exceptions\ImpersonationException`, with a message you can show the administrator.

`stop()` switches back to the administrator and returns them. It returns `null` in two cases:

- Nobody was being impersonated. Nothing changes.
- The administrator's account was deleted, or their password changed, meanwhile. The device is signed out.

Check `isImpersonating()` first to tell these apart.

## Showing it in your application

```php
$impersonationService->isImpersonating();
$impersonationService->impersonator();
```

Use these to show a banner with a way back.

## What changes while impersonating

- **It isn't a sign-in.** The person gets no sign-in alert, no device is recorded for them, and no remember cookie is set. The administrator's device stays in the administrator's [device list](devices.md), so signing it out from there still works.
- **The [security log](security-log.md) names the administrator.** Starting and stopping are logged, and so is everything done meanwhile, with `impersonator_id` set.
- **Security emails still go out.** If the administrator changes the person's password, the person is told.
- **It needs a browser.** Impersonation can't start from a request made with an [application token](api-clients.md), and no token is issued from a session that is impersonating.
- **Signing out ends the impersonation first**, then signs the administrator out. The person's other devices stay signed in.
