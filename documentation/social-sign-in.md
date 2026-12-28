# Signing in with a provider

- [Introduction](#introduction)
- [Setting up](#setting-up)
- [Providers from Socialite](#providers-from-socialite)
- [Writing a provider](#writing-a-provider)
- [Signing in from a browser](#signing-in-from-a-browser)
- [Signing in from an application](#signing-in-from-an-application)
- [New accounts and existing addresses](#new-accounts-and-existing-addresses)
- [Adding and removing providers](#adding-and-removing-providers)
- [Confirming it's them with a provider](#confirming-its-them-with-a-provider)
- [Accounts without a password](#accounts-without-a-password)

## Introduction

People can sign in, register, and add a way to sign in with an outside provider, such as Apple, Google, or GitHub. Auth requires no provider. It gives you the contract, the storage, and the sign-in, and you register the providers you want.

A provider sign-in is a first factor like a password, so everything else still applies, including [two-factor authentication](two-factor-authentication.md), [new device checks](signing-in.md#new-device-checks), [sign-in alerts](emails.md#sign-in-alerts), [devices](devices.md), the [security log](security-log.md), and [application tokens](api-clients.md). A provider's own two-factor is out of Auth's sight, so a person with two-factor on gives their code after the provider too.

Each linked provider is a row in the `social_accounts` table, matched by the provider's own ID for the person. That ID is what Auth trusts, not the email address, so a provider that hides addresses, such as Apple's relay addresses, works too.

## Setting up

Switch on the `social_sign_in` [feature](configuration.md#features), and register each provider under `social.providers`, keyed by a name of your choosing. The name is kept with every linked account, so choose it once:

```php
'features' => [
    // ...
    'social_sign_in' => true,
],

'social' => [
    'providers' => [
        'apple' => App\Auth\AppleProvider::class,
        'github' => [
            'class' => App\Auth\GitHubProvider::class,
            'clientId' => env('GITHUB_CLIENT_ID'),
        ],
    ],
    'registration' => true,
    'link_verified_emails' => false,
],
```

A provider is made by the container, so it can ask for its own dependencies. It's given its name as `$key`, and an array's other values as constructor arguments by name.

For a provider that needs to be built in code, register it from a service provider instead:

```php
use Haztakki\Auth\Social\SocialProviderFactory;
use Illuminate\Contracts\Container\Container;
use Illuminate\Support\Facades\App;

App::make(SocialProviderFactory::class)->extend('acme', fn (Container $container, string $key): AcmeProvider => new AcmeProvider($key));
```

`SocialProviderFactory::names()` lists the providers, so a front end can draw a button for each.

## Providers from Socialite

`Haztakki\Auth\Social\SocialiteProvider` turns any [Socialite](https://laravel.com/docs/socialite) driver into a provider, including the [SocialiteProviders](https://socialiteproviders.com) drivers. Install Socialite and set up each driver as its documentation says, then register it:

```bash
composer require laravel/socialite
```

```php
'social' => [
    'providers' => [
        'github' => Haztakki\Auth\Social\SocialiteProvider::class,
        'google' => [
            'class' => Haztakki\Auth\Social\SocialiteProvider::class,
            'scopes' => ['openid', 'email', 'profile'],
        ],
    ],
],
```

It takes these options:

| Option | Default | Meaning |
|---|---|---|
| `driver` | The provider's name | The Socialite driver, when it differs from the name |
| `displayName` | The name as a headline, such as `Github` | The name shown to people |
| `scopes` | None | Scopes added to the driver's own |
| `stateless` | `false` | Keeps no state in the session, for a provider that returns with a `POST` from another site |
| `verifiesEmails` | `false` | Counts every address the provider gives as verified |

Socialite doesn't say whether an address is verified, so an address counts as verified only when the provider sends `email_verified` as true, as Google and Apple do, or `verifiesEmails` is on. Turn it on only for a provider that never gives an address it hasn't checked.

`identityFromToken()` accepts an access token from a Socialite OAuth 2 driver, and refuses a token sent with a `nonce`, which it can't check. To accept an ID token from the device's own sign-in sheet, such as from Sign in with Apple, extend the class and check the token in `identityFromToken()`.

## Writing a provider

A provider implements `Haztakki\Auth\Contracts\SocialProvider`:

```php
use Haztakki\Auth\Contracts\SocialProvider;
use Haztakki\Auth\Exceptions\SocialSignInFailedException;
use Haztakki\Auth\Exceptions\UnsupportedSocialFlowException;
use Haztakki\Auth\Social\SocialIdentity;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\RedirectResponse;

final class AcmeProvider implements SocialProvider
{
    public function __construct(
        private readonly string $key,
    ) {}

    public function name(): string
    {
        return 'Acme';
    }

    public function redirect(Request $request): RedirectResponse
    {
        // Send the browser to the provider, with a state value kept in the session.
    }

    public function identityFromCallback(Request $request): SocialIdentity
    {
        // Check the state, swap the code for the person's details, and return them.
        return new SocialIdentity($this->key, $id, $email, emailVerified: true, name: $name);
    }

    public function identityFromToken(string $token, ?string $nonce = null): SocialIdentity
    {
        throw UnsupportedSocialFlowException::token($this->key);
    }
}
```

- `name()` is shown to people, in messages and in [sign-in alerts](emails.md#sign-in-alerts).
- `identityFromToken()` checks a token from the device's own sign-in sheet, such as an ID token, and the `nonce` the application sent with it.
- A provider that can't do one of the two ways throws `UnsupportedSocialFlowException`.
- When the provider refuses the person, or the token doesn't check out, throw `SocialSignInFailedException::for($this)`. It's a `ValidationException` on `provider`.
- The `SocialIdentity` it returns names the provider by `$key`, and holds the provider's `id` for the person, `email`, `emailVerified`, `name`, and `avatar`. Only the `id` is required. Say an address is verified only when the provider says so.

## Signing in from a browser

Auth registers no routes, so add a redirect route and a callback route:

```php
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Services\SignInRedirectService;
use Haztakki\Auth\Services\SocialSignInService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;
use Illuminate\Support\Facades\Session;
use Symfony\Component\HttpFoundation\RedirectResponse;

Route::get('/sign-in/{provider}', function (Request $request, string $provider, SocialSignInService $socialSignInService): RedirectResponse {
    Session::put('remember', $request->query('remember'));

    return $socialSignInService->redirect($provider, $request);
})
    ->middleware('guest')
    ->name('social.redirect');

Route::get('/sign-in/{provider}/callback', function (Request $request, string $provider, SocialSignInService $socialSignInService, SignInRedirectService $signInRedirectService): RedirectResponse {
    $result = $socialSignInService->attemptCallback($provider, Session::pull('remember'), $request);

    return match ($result) {
        SignInResult::SignedIn => Redirect::to($signInRedirectService->destination()),
        SignInResult::TwoFactorRequired => Redirect::route('two-factor.challenge'),
        SignInResult::DeviceVerificationRequired => Redirect::route('login.device'),
    };
})
    ->middleware('guest')
    ->name('social.callback');
```

`attemptCallback()` returns a `SignInResult`, as a password sign-in does, so the [two-factor challenge](signing-in.md#the-two-factor-challenge) and [new device check](signing-in.md#new-device-checks) carry on from there. Its errors are on `provider`. An unknown provider throws `UnknownSocialProviderException`, so check the name with `SocialProviderFactory::has()` first, or limit the route to the names you registered.

Sign in with Apple returns to the callback with a `POST` from Apple's site, so accept `POST` there and leave the route out of CSRF protection. Browsers leave a `lax` session cookie off a `POST` from another site, so that provider can't keep its state, or the remember choice, in the session.

If your own code has already checked an identity with its provider, sign it in with `attempt($identity, $remember, $request)`.

## Signing in from an application

A phone application signs in with the device's own sheet, such as Sign in with Apple on iOS or Credential Manager on Android, and sends the token it gets to your API. `attemptSocial()` checks it with the provider and signs the application in, as [any other sign-in](api-clients.md#signing-an-application-in) does:

```php
Route::post('/api/sign-in/provider', function (Request $request, SignInService $signInService): array {
    $request->validate([
        ...Client::rules(),
        'provider' => ['required', 'string'],
        'token' => ['required', 'string'],
        'nonce' => ['nullable', 'string'],
        'remember' => ['nullable', 'string'],
    ]);

    return $signInService->forClient(Client::fromRequest($request))
        ->attemptSocial($request->input('provider'), $request->input('token'), $request->input('nonce'), $request->input('remember'), $request)
        ->toArray();
});
```

For Sign in with Apple, the application makes a random nonce, gives Apple its SHA-256 hash, and sends the nonce itself with the token. The provider checks that the token's `nonce` claim is the hash of the one sent, so a token taken from another sign-in is no use.

## New accounts and existing addresses

When nobody has linked the provider's ID yet:

- With no account for its email address, Auth makes one, with the provider's name for the person, or else the part of the address before the `@`. The address is verified if the provider says it is. The new account has no password. Set `social.registration` to `false` to make no accounts this way.
- With an account that already has the address, Auth refuses, and asks the person to sign in their usual way and add the provider from their account. Otherwise anyone who could get a provider to show someone else's address could take over their account. Set `social.link_verified_emails` to `true` to link the provider to that account instead, when both the provider and the account say the address is verified. Only do so if you trust every provider you've registered to verify addresses.
- With no email address at all, Auth refuses, as an account made this way needs one.

A sign-in skips the [new device check](signing-in.md#new-device-checks) only when the provider verified the account's own email address, as an emailed code would.

## Adding and removing providers

`SocialAccountService` manages the providers on an account:

```php
use Haztakki\Auth\Services\SocialAccountService;
use Haztakki\Auth\Social\SocialProviderFactory;

$identity = $socialProviderFactory->make($provider)->identityFromCallback($request);

$socialAccountService->link($user, $identity);
```

- `link()` needs the person to have [confirmed who they are](confirming-identity.md) recently. A provider ID that's linked to someone else is refused.
- `unlink($user, $account)` is refused when it's the person's last way to sign in, so with no password, passkey, verified phone number, emailed codes, or other provider.
- `accounts($user)` lists them for an account page, oldest first, each with its `provider`, `email`, `created_at`, and `last_used_at`. `User::socialAccounts()` is the relation.

Adding and removing are logged as `social_account_linked` and `social_account_unlinked`. Deleting an account deletes its providers, and so does [reclaiming an account](profile.md#reclaiming-an-account), so whoever made it can't sign back in.

## Confirming it's them with a provider

A person can [confirm who they are](confirming-identity.md) by signing in with a provider already on their account. Get the identity from the provider again, then:

```php
$identityConfirmationService->confirmSocial($user, $identity);
```

It counts as a first factor, like a password, so it doesn't satisfy [`RequireSecondFactor`](confirming-identity.md#requiring-a-second-factor).

## Accounts without a password

An account made by a provider has no password, so the `password` column of your `users` table must allow `null`. Auth's migrations change it.

`User::hasPassword()` says whether there is one, so an account page can offer to set a password rather than change it. `changePassword()` sets one either way. Signing in or confirming with a password fails for an account without one.
