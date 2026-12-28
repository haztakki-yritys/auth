# Impersonation

- [Introduction](#introduction)
- [Starting and stopping](#starting-and-stopping)
- [Impersonating in an application](#impersonating-in-an-application)
- [Refusing what an administrator must not do](#refusing-what-an-administrator-must-not-do)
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

## Impersonating in an application

An [application](api-clients.md) that signs in with a token can impersonate too. It starts in two steps, as the application an administrator uses may not be the one they'll act in.

First, the administrator's application or browser asks for a handover. Check who's asking, as for a browser:

```php
Route::post('/api/users/{user}/impersonation', function (#[CurrentUser] User $administrator, User $user, ImpersonationService $impersonationService): array {
    return ['handover' => $impersonationService->prepareForClient($administrator, $user)];
})
    ->middleware(['auth:token', 'can:impersonate,user']);
```

Then the other application swaps the handover for a token. It has no token yet, so the route has no `auth` middleware. Give it a `throttle`:

```php
Route::post('/api/impersonation', function (Request $request, ImpersonationService $impersonationService): array {
    $request->validate(['handover' => ['required', 'string'], ...Client::rules()]);

    $token = $impersonationService->startForClient($request->string('handover')->toString(), Client::fromRequest($request), $request);

    return ['token' => $token->token];
})
    ->middleware('throttle:10,1');
```

A handover works once, for 60 seconds. Anyone who has it can use it in that time, so never put it in a web address, where histories and logs keep it. One that's used up, has run out, or was asked for by someone who has since signed out or changed their password throws a `ValidationException` on `handover`. An application that's refused for another reason, such as still impersonating someone else, can use the same handover once that's put right.

The token acts as the person, and `impersonator()` returns the administrator. It lasts an hour at most and is never renewed. It ends sooner when:

- the application calls `stop()`, or signs out,
- the administrator signs out of the device they started from, or that device is signed out or expires,
- the person's devices are signed out, such as by a password change, or
- the `impersonation` feature is switched off.

The administrator stays signed in where they started. `stop()` returns them, but there's nobody to switch back to in the other application, so forget the token there.

Pass `$abilities` as the third argument of `prepareForClient()` to limit what the token can do. See [Abilities](api-clients.md#abilities).

Requires the `api_tokens` and `device_sessions` [features](configuration.md#features) as well as `impersonation`.

| Option | Default | What it does |
|---|---|---|
| `impersonation.handover_expiry_in_seconds` | `60` | How long a handover can be swapped for a token |
| `impersonation.expiry_in_minutes` | `60` | How long the token lasts at most |

## Refusing what an administrator must not do

Impersonating lets an administrator do anything the person can, unless you refuse it. Add the `RefuseWhileImpersonating` middleware to routes that should stay the person's own, such as changing their password or deleting their account:

```php
use Haztakki\Auth\Http\Middleware\RefuseWhileImpersonating;

Route::delete('/account', [AccountController::class, 'destroy'])
    ->middleware(['auth', RefuseWhileImpersonating::class]);
```

It works for browsers and tokens. An application gets a `403` with the `code` `not_while_impersonating`, and a browser gets a 403 page.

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
- **`start()` needs a browser.** An application uses a [handover](#impersonating-in-an-application) instead. Nobody can sign in to an application or get another token while impersonating.
- **Signing out of a browser ends the impersonation first**, then signs the administrator out. The person's other devices stay signed in.
