<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Exceptions\UnsupportedSocialFlowException;
use Haztakki\Auth\Services\SocialSignInService;
use Haztakki\Auth\Social\SocialIdentity;
use Haztakki\Auth\Social\SocialiteProvider;
use Haztakki\Auth\Social\SocialProviderFactory;
use Illuminate\Http\RedirectResponse;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Validation\ValidationException;
use Laravel\Socialite\Contracts\Factory;
use Laravel\Socialite\Contracts\Provider;
use Laravel\Socialite\Two\AbstractProvider;
use Laravel\Socialite\Two\InvalidStateException;
use Laravel\Socialite\Two\User as SocialiteUser;

beforeEach(function (): void {
    Notification::fake();

    Config::set('haztakki-auth.features.social_sign_in', true);

    $this->driver = Mockery::mock(AbstractProvider::class);

    $this->drivers = [];

    $socialite = Mockery::mock(Factory::class);

    $socialite->allows('driver')->andReturnUsing(function (string $name): Provider {
        $this->drivers[] = $name;

        return $this->driver;
    });

    App::instance(Factory::class, $socialite);
});

/**
 * @param  array<string, mixed>  $raw
 */
function socialiteUser(?string $email = 'ada@example.com', array $raw = []): SocialiteUser
{
    return new SocialiteUser()
        ->setRaw($raw)
        ->map([
            'id' => 1234,
            'email' => $email,
            'name' => 'Ada Lovelace',
            'avatar' => 'https://example.test/ada.png',
        ]);
}

it('names a provider from its key unless given a name', function (): void {
    expect(new SocialiteProvider('linkedin-openid')->name())
        ->toBe('Linkedin Openid')
        ->and(new SocialiteProvider('linkedin-openid', displayName: 'LinkedIn')->name())
        ->toBe('LinkedIn');
});

it('sends a browser to the driver named by its key, with its scopes', function (): void {
    $this->driver->expects('scopes')->with(['read:user']);

    $this->driver->expects('redirect')->andReturn(new RedirectResponse('https://github.example/authorize'));

    $response = new SocialiteProvider('github', scopes: ['read:user'])->redirect(Request::instance());

    expect($response->getTargetUrl())
        ->toBe('https://github.example/authorize')
        ->and($this->drivers)
        ->toBe(['github']);
});

it('reads the person from the driver’s callback', function (): void {
    $this->driver->expects('user')->andReturn(socialiteUser());

    $identity = new SocialiteProvider('work', driver: 'github')->identityFromCallback(Request::instance());

    expect($identity->provider)
        ->toBe('work')
        ->and($identity->id)
        ->toBe('1234')
        ->and($identity->email)
        ->toBe('ada@example.com')
        ->and($identity->emailVerified)
        ->toBeFalse()
        ->and($identity->name)
        ->toBe('Ada Lovelace')
        ->and($identity->avatar)
        ->toBe('https://example.test/ada.png')
        ->and($this->drivers)
        ->toBe(['github']);
});

it('counts an email address as verified only when the provider says so', function (?string $email, array $raw, bool $verifiesEmails, bool $verified): void {
    $this->driver->expects('user')->andReturn(socialiteUser($email, $raw));

    expect(new SocialiteProvider('acme', verifiesEmails: $verifiesEmails)->identityFromCallback(Request::instance())->emailVerified)->toBe($verified);
})
    ->with([
        'email_verified' => ['ada@example.com', ['email_verified' => true], false, true],
        'email_verified as a string' => ['ada@example.com', ['email_verified' => 'true'], false, true],
        'email_verified false' => ['ada@example.com', ['email_verified' => 'false'], false, false],
        'a provider that verifies every address' => ['ada@example.com', [], true, true],
        'no address' => [null, [], true, false],
    ]);

it('refuses a callback whose state doesn’t match', function (): void {
    $this->driver->expects('user')->andThrow(new InvalidStateException);

    new SocialiteProvider('acme')->identityFromCallback(Request::instance());
})
    ->throws(ValidationException::class, 'Signing in with Acme didn’t work. Please try again.');

it('refuses a callback the driver throws its own error for, and reports the error', function (): void {
    Exceptions::fake();

    $this->driver->expects('user')->andThrow(new RuntimeException('The ID token has expired.'));

    expect(fn (): SocialIdentity => new SocialiteProvider('acme')->identityFromCallback(Request::instance()))
        ->toThrow(ValidationException::class, 'Signing in with Acme didn’t work. Please try again.');

    Exceptions::assertReported(RuntimeException::class);
});

it('refuses a token the driver throws its own error for, and reports the error', function (): void {
    Exceptions::fake();

    $this->driver->expects('userFromToken')->andThrow(new RuntimeException('The ID token has expired.'));

    expect(fn (): SocialIdentity => new SocialiteProvider('acme')->identityFromToken('access-token'))
        ->toThrow(ValidationException::class, 'Signing in with Acme didn’t work. Please try again.');

    Exceptions::assertReported(RuntimeException::class);
});

it('keeps no state when told not to', function (): void {
    $this->driver->expects('stateless');

    $this->driver->expects('user')->andReturn(socialiteUser());

    new SocialiteProvider('acme', stateless: true)->identityFromCallback(Request::instance());
});

it('reads the person from an access token', function (): void {
    $this->driver->expects('userFromToken')
        ->with('access-token')
        ->andReturn(socialiteUser());

    expect(new SocialiteProvider('acme')->identityFromToken('access-token')->id)->toBe('1234');
});

it('refuses a token sent with a nonce it can’t check', function (): void {
    new SocialiteProvider('acme')->identityFromToken('id-token', 'nonce');
})
    ->throws(UnsupportedSocialFlowException::class);

it('refuses a token for a driver that can’t read one', function (): void {
    $this->driver = Mockery::mock(Provider::class);

    new SocialiteProvider('acme')->identityFromToken('access-token');
})
    ->throws(UnsupportedSocialFlowException::class);

it('signs a person in when configured as a provider', function (): void {
    Config::set('haztakki-auth.social.providers', [
        'github' => ['class' => SocialiteProvider::class, 'displayName' => 'GitHub', 'verifiesEmails' => true],
    ]);

    $this->driver->expects('user')->andReturn(socialiteUser());

    $result = App::make(SocialSignInService::class)->attemptCallback('github', null, Request::instance());

    expect($result)
        ->toBe(SignInResult::SignedIn)
        ->and(Auth::user()?->hasVerifiedEmail())
        ->toBeTrue()
        ->and(Auth::user()
            ?->socialAccounts()
            ->sole()->provider_user_id)
        ->toBe('1234')
        ->and(App::make(SocialProviderFactory::class)->displayName('github'))
        ->toBe('GitHub');
});
