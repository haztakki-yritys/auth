<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Haztakki\Auth\Exceptions\TooManyAttemptsException;
use Haztakki\Auth\Exceptions\UnknownSocialProviderException;
use Haztakki\Auth\Exceptions\UnsupportedSocialFlowException;
use Haztakki\Auth\Models\SocialAccount;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\SocialAccountService;
use Haztakki\Auth\Services\SocialSignInService;
use Haztakki\Auth\Social\SocialIdentity;
use Haztakki\Auth\Social\SocialProviderFactory;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Testing\FakeSocialProvider;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Auth\Events\Registered;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Validation\ValidationException;

beforeEach(function (): void {
    Notification::fake();

    Config::set('haztakki-auth.features.social_sign_in', true);

    $this->provider = FakeSocialProvider::register('acme', 'Acme');
});

function socialCallback(bool|string|null $remember = null): SignInResult
{
    return App::make(SocialSignInService::class)->attemptCallback('acme', $remember, Request::instance());
}

/**
 * @return array<string, mixed>
 */
function signedInDetails(User $user): array
{
    return $user->securityEvents()
        ->where('type', 'signed_in')
        ->sole()
        ->details;
}

function linkAcme(User $user, string $id = 'acme-1', ?string $email = null): SocialAccount
{
    return $user->socialAccounts()->create([
        'provider' => 'acme',
        'provider_user_id' => $id,
        'email' => $email ?? $user->email,
    ]);
}

it('makes an account for a new identity and signs it in', function (): void {
    Event::fake([Registered::class]);

    $this->provider->signsInAs('acme-1', 'Ada@Example.com', name: 'Ada Lovelace');

    expect(socialCallback())->toBe(SignInResult::SignedIn);

    $user = User::query()->sole();

    expect(Auth::id())
        ->toBe($user->getKey())
        ->and($user->email)
        ->toBe('ada@example.com')
        ->and($user->name)
        ->toBe('Ada Lovelace')
        ->and($user->hasVerifiedEmail())
        ->toBeTrue()
        ->and($user->hasPassword())
        ->toBeFalse()
        ->and($user->socialAccounts()->sole()->provider_user_id)
        ->toBe('acme-1');

    Event::assertDispatched(Registered::class);

    $this->assertSecurityLogged($user, 'social_account_linked');
});

it('leaves a new account’s email address unverified when the provider hasn’t verified it', function (): void {
    $this->provider->signsInAs('acme-1', 'ada@example.com', emailVerified: false);

    socialCallback();

    $user = User::query()->sole();

    expect($user->hasVerifiedEmail())
        ->toBeFalse()
        ->and($user->name)
        ->toBe('ada');
});

it('signs in the account an identity is linked to, and logs the provider', function (): void {
    $user = User::factory()->create();

    linkAcme($user);

    $this->provider->signsInAs('acme-1', 'someone-else@example.com');

    expect(socialCallback())
        ->toBe(SignInResult::SignedIn)
        ->and(Auth::id())
        ->toBe($user->getKey())
        ->and($user->socialAccounts()->sole()->last_used_at)
        ->not->toBeNull()
        ->and(signedInDetails($user))
        ->toMatchArray(['provider' => 'acme']);
});

it('asks for the two-factor code after a provider sign-in, and logs the provider when it’s done', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    linkAcme($user);

    $this->provider->signsInAs('acme-1', $user->email);

    expect(socialCallback())
        ->toBe(SignInResult::TwoFactorRequired)
        ->and(Auth::check())
        ->toBeFalse();

    App::make(SignInService::class)->completeTwoFactorChallenge($this->twoFactorCode($user), Request::instance());

    expect(Auth::id())
        ->toBe($user->getKey())
        ->and(signedInDetails($user))
        ->toMatchArray(['provider' => 'acme']);
});

it('checks a new device unless the provider verified the account’s own email address', function (?string $email, bool $verified, SignInResult $result): void {
    Config::set('haztakki-auth.features.new_device_verification', true);

    $user = User::factory()->create(['email' => 'ada@example.com']);

    linkAcme($user);

    $this->provider->signsInAs('acme-1', $email, $verified);

    expect(socialCallback())->toBe($result);
})
    ->with([
        'verified, the same address' => ['ADA@example.com', true, SignInResult::SignedIn],
        'not verified' => ['ada@example.com', false, SignInResult::DeviceVerificationRequired],
        'another address' => ['relay@private.example', true, SignInResult::DeviceVerificationRequired],
        'no address' => [null, false, SignInResult::DeviceVerificationRequired],
    ]);

it('names the provider in a sign-in alert', function (): void {
    $user = User::factory()->create();

    linkAcme($user);

    $this->provider->signsInAs('acme-1');

    socialCallback();

    Notification::assertSentTo($user, UnrecognisedSignIn::class, fn (UnrecognisedSignIn $alert): bool => $alert->provider === 'Acme'
        && str_contains((string) $alert->toMail($user)->render(), 'Acme'));
});

it('refuses to sign in to an account that has the email address but no link', function (): void {
    User::factory()->create(['email' => 'ada@example.com']);

    $this->provider->signsInAs('acme-2', 'ada@example.com');

    socialCallback();
})
    ->throws(ValidationException::class, 'An account already uses this email address. Sign in your usual way, then add Acme from your account.');

it('links an account with the same verified email address when allowed', function (): void {
    Config::set('haztakki-auth.social.link_verified_emails', true);

    $user = User::factory()->create(['email' => 'ada@example.com']);

    $this->provider->signsInAs('acme-2', 'ada@example.com');

    expect(socialCallback())
        ->toBe(SignInResult::SignedIn)
        ->and(Auth::id())
        ->toBe($user->getKey())
        ->and($user->socialAccounts()->sole()->provider_user_id)
        ->toBe('acme-2');
});

it('never links an account automatically unless both addresses are verified', function (bool $providerVerified, bool $accountVerified): void {
    Config::set('haztakki-auth.social.link_verified_emails', true);

    $factory = User::factory();

    ($accountVerified ? $factory : $factory->unverified())->create(['email' => 'ada@example.com']);

    $this->provider->signsInAs('acme-2', 'ada@example.com', $providerVerified);

    expect(fn (): mixed => socialCallback())
        ->toThrow(ValidationException::class)
        ->and(SocialAccount::query()->count())
        ->toBe(0);
})
    ->with([
        'provider unverified' => [false, true],
        'account unverified' => [true, false],
    ]);

it('makes no account when registration is off', function (): void {
    Config::set('haztakki-auth.social.registration', false);

    $this->provider->signsInAs('acme-1', 'ada@example.com');

    expect(fn (): mixed => socialCallback())
        ->toThrow(ValidationException::class, 'There’s no account linked to this Acme account.')
        ->and(User::query()->count())
        ->toBe(0);
});

it('makes no account for an identity without an email address', function (): void {
    $this->provider->signsInAs('acme-1');

    socialCallback();
})
    ->throws(ValidationException::class, 'Your Acme account didn’t share an email address, so it can’t make an account here.');

it('refuses a provider that isn’t registered', function (): void {
    App::make(SocialSignInService::class)->attemptCallback('nobody', null, Request::instance());
})
    ->throws(UnknownSocialProviderException::class);

it('refuses a provider sign-in while the feature is off', function (): void {
    Config::set('haztakki-auth.features.social_sign_in', false);

    $this->provider->signsInAs('acme-1', 'ada@example.com');

    socialCallback();
})
    ->throws(FeatureDisabledException::class);

it('refuses an identity the provider couldn’t confirm', function (): void {
    socialCallback();
})
    ->throws(ValidationException::class, 'Signing in with Acme didn’t work. Please try again.');

it('limits attempts as every other sign-in', function (): void {
    foreach (range(1, 5) as $attempt) {
        try {
            socialCallback();
        } catch (ValidationException) {
        }
    }

    socialCallback();
})
    ->throws(TooManyAttemptsException::class);

it('refuses an identity from another provider', function (): void {
    App::make(SocialProviderFactory::class)->extend('other', fn (): FakeSocialProvider => $this->provider);

    $this->provider->signsInAs('acme-1', 'ada@example.com');

    App::make(SocialSignInService::class)->attemptCallback('other', null, Request::instance());
})
    ->throws(LogicException::class);

it('sends a browser to the provider', function (): void {
    $response = App::make(SocialSignInService::class)->redirect('acme', Request::instance());

    expect($response->getTargetUrl())->toBe('https://acme.example/authorize');
});

it('says when a provider can’t sign in by redirect', function (): void {
    $this->provider->withoutRedirect();

    App::make(SocialSignInService::class)->redirect('acme', Request::instance());
})
    ->throws(UnsupportedSocialFlowException::class);

it('gives an application a token for a new identity, passing the nonce to the provider', function (): void {
    $this->provider->signsInAs('acme-1', 'ada@example.com');

    $signIn = App::make(SignInService::class)
        ->forClient($this->fakeClient())
        ->attemptSocial('acme', 'id-token', 'nonce-1', null, signInRequest());

    expect($signIn->result)
        ->toBe(SignInResult::SignedIn)
        ->and($signIn->token?->device->isFor(User::query()->sole()))
        ->toBeTrue()
        ->and($this->provider->token)
        ->toBe('id-token')
        ->and($this->provider->nonce)
        ->toBe('nonce-1')
        ->and(Auth::check())
        ->toBeFalse();
});

it('asks an application for the two-factor code after a provider sign-in, and logs the provider when it’s done', function (): void {
    $key = new DpopKey;

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    linkAcme($user);

    $this->provider->signsInAs('acme-1', $user->email);

    $clientSignIn = App::make(SignInService::class)->forClient($this->fakeClient(key: $key));

    $challenge = $clientSignIn->attemptSocial('acme', 'id-token', null, null, signInRequest());

    expect($challenge->result)->toBe(SignInResult::TwoFactorRequired);

    $signIn = $clientSignIn->completeTwoFactorChallenge((string) $challenge->challenge, $this->twoFactorCode($user), signInRequest());

    expect($signIn->result)
        ->toBe(SignInResult::SignedIn)
        ->and(signedInDetails($user))
        ->toMatchArray(['provider' => 'acme']);
});

it('says when a provider can’t sign in with a token', function (): void {
    $this->provider->withoutTokens();

    App::make(SignInService::class)
        ->forClient($this->fakeClient())
        ->attemptSocial('acme', 'id-token', null, null, signInRequest());
})
    ->throws(UnsupportedSocialFlowException::class);

it('links a provider once the person has confirmed it’s them', function (): void {
    $user = User::factory()->create();

    expect(fn (): mixed => App::make(SocialAccountService::class)->link($user, new SocialIdentity('acme', 'acme-1')))
        ->toThrow(ValidationException::class, 'Confirm it’s you before adding a way to sign in.');

    $this->confirmIdentity($user);

    $socialAccountService = App::make(SocialAccountService::class);

    $account = $socialAccountService->link($user, new SocialIdentity('acme', 'acme-1', 'relay@private.example', true));

    expect($account->user->is($user))
        ->toBeTrue()
        ->and($account->email_verified_at)
        ->not->toBeNull()
        ->and($socialAccountService->link($user, new SocialIdentity('acme', 'acme-1'))->is($account))
        ->toBeTrue()
        ->and($socialAccountService->accounts($user)->modelKeys())
        ->toBe([$account->getKey()]);

    $this->assertSecurityLogged($user, 'social_account_linked');
});

it('refuses to link a provider account linked to someone else', function (): void {
    linkAcme(User::factory()->create());

    $user = User::factory()->create();

    $this->confirmIdentity($user);

    App::make(SocialAccountService::class)->link($user, new SocialIdentity('acme', 'acme-1'));
})
    ->throws(ValidationException::class, 'That Acme account is already linked to another account.');

it('refuses to remove the last way to sign in', function (): void {
    Config::set('haztakki-auth.features.email_sign_in', false);

    $user = User::factory()->create(['password' => null]);

    $account = linkAcme($user);

    expect(fn (): mixed => App::make(SocialAccountService::class)->unlink($user, $account))
        ->toThrow(ValidationException::class, 'Add another way to sign in before removing this one.');

    $secondAccount = linkAcme($user, 'acme-2');

    App::make(SocialAccountService::class)->unlink($user, $account);

    expect($user->socialAccounts()
        ->sole()
        ->is($secondAccount))->toBeTrue();

    $this->assertSecurityLogged($user, 'social_account_unlinked');
});

it('removes a provider from an account that has a password', function (): void {
    Config::set('haztakki-auth.features.email_sign_in', false);

    $user = User::factory()->create();

    $account = linkAcme($user);

    App::make(SocialAccountService::class)->unlink($user, $account);

    expect($user->socialAccounts()->count())->toBe(0);
});

it('never removes another person’s provider', function (): void {
    $account = linkAcme(User::factory()->create());

    App::make(SocialAccountService::class)->unlink(User::factory()->create(), $account);
})
    ->throws(ValidationException::class);

it('confirms it’s them with a linked provider', function (): void {
    $user = User::factory()->create(['password' => null]);

    linkAcme($user);

    expect(fn (): mixed => App::make(IdentityConfirmationService::class)->confirmSocial($user, new SocialIdentity('acme', 'acme-2')))
        ->toThrow(ValidationException::class, 'That Acme account isn’t linked to yours.');

    App::make(IdentityConfirmationService::class)->confirmSocial($user, new SocialIdentity('acme', 'acme-1'));

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))
        ->toBeTrue()
        ->and(App::make(IdentityConfirmationService::class)->isConfirmedWithSecondFactor($user))
        ->toBeFalse();
});

it('copes with an account that has no password', function (): void {
    $user = User::factory()->create(['password' => null]);

    expect(fn (): mixed => App::make(IdentityConfirmationService::class)->confirmPassword($user, ''))
        ->toThrow(ValidationException::class)
        ->and(fn (): mixed => App::make(SignInService::class)->attemptPassword($user->email, '', null, Request::instance()))
        ->toThrow(ValidationException::class);

    $user->changePassword('a new password');

    expect($user->refresh()->hasPassword())->toBeTrue();
});

it('removes linked providers when an account is taken back by its address’s owner', function (): void {
    $user = User::factory()->create();

    linkAcme($user);

    expect(App::make(AccountSecurityService::class)->removeAddedSignInMethods($user))
        ->toContain('social_accounts')
        ->and($user->socialAccounts()->count())
        ->toBe(0);
});

it('deletes linked providers with the account', function (): void {
    $user = User::factory()->create();

    linkAcme($user);

    $user->delete();

    expect(SocialAccount::query()->count())->toBe(0);
});

it('makes configured providers through the container, with their key and options', function (): void {
    Config::set('haztakki-auth.social.providers', [
        'plain' => FakeSocialProvider::class,
        'named' => ['class' => FakeSocialProvider::class, 'displayName' => 'Named Provider'],
    ]);

    $factory = App::make(SocialProviderFactory::class);

    expect($factory->make('plain'))
        ->toBeInstanceOf(FakeSocialProvider::class)
        ->and($factory->make('plain')->key)
        ->toBe('plain')
        ->and($factory->make('named')->name())
        ->toBe('Named Provider')
        ->and($factory->names())
        ->toBe(['plain', 'named', 'acme'])
        ->and($factory->displayName('removed'))
        ->toBe('removed');
});

it('refuses a configured provider that isn’t one', function (): void {
    Config::set('haztakki-auth.social.providers', ['wrong' => stdClass::class]);

    App::make(SocialProviderFactory::class)->make('wrong');
})
    ->throws(LogicException::class);
