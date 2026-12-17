# Impersonation

- [Introduction](#introduction)
- [Starting and stopping](#starting-and-stopping)
- [Showing it in your application](#showing-it-in-your-application)
- [What changes while impersonating](#what-changes-while-impersonating)

## Introduction

Impersonation lets an admin act as someone else, to see what they see, then switch back.

It's off by default. Switch it on in the configuration:

```php
'features' => [
    'impersonation' => true,
],
```

Impersonation needs the `HandleRemoteSignOut` [middleware](devices.md#setting-up) in your `web` group, even with the `device_sessions` feature off. It signs the device out if the admin's account is deleted or their password changes.

## Starting and stopping

Who may impersonate whom is for your application to decide, with a gate or policy. For example, define an `impersonate` gate in a service provider's `boot()` method:

```php
use App\Models\User;
use Illuminate\Support\Facades\Gate;

Gate::define('impersonate', fn (User $admin, User $user): bool => $admin->is_admin);
```

Then check it before starting:

```php
use Haztakki\Auth\Services\ImpersonationService;
use Illuminate\Support\Facades\Gate;

public function store(Request $request, User $user, ImpersonationService $impersonationService): RedirectResponse
{
    Gate::authorize('impersonate', $user);

    $impersonationService->start($request->user(), $user);

    return redirect()->route('dashboard');
}

public function destroy(ImpersonationService $impersonationService): RedirectResponse
{
    $impersonationService->stop();

    return redirect()->route('admin.users.index');
}
```

Nobody can impersonate themselves, or start a second impersonation without stopping the first. Either throws a `Haztakki\Auth\Exceptions\ImpersonationException`, with a message you can show the admin.

`stop()` switches back to the admin and returns them. It returns `null` in two cases:

- Nobody was being impersonated. Nothing changes.
- The admin's account was deleted, or their password changed, meanwhile. The device is signed out.

Check `isImpersonating()` first to tell these apart.

## Showing it in your application

```php
$impersonationService->isImpersonating();
$impersonationService->impersonator();
```

Use these to show a banner with a way back.

## What changes while impersonating

- **It isn't a sign-in.** The person gets no sign-in alert, no device is recorded for them, and no remember cookie is set. The admin's device stays in the admin's [device list](devices.md), so signing it out from there still works.
- **The [security log](security-log.md) names the admin.** Starting and stopping are logged, and so is everything done meanwhile, with `impersonator_id` set.
- **Security emails still go out.** If the admin changes the person's password, the person is told.
- **It needs a browser.** Impersonation can't start from a request made with an [application token](api-clients.md), and no token is issued from a session that is impersonating.
- **Signing out ends the impersonation first**, then signs the admin out. The person's other devices stay signed in.
