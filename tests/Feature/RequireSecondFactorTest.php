<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Http\Middleware\RequireSecondFactor;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TrustedDeviceService;
use Haztakki\Auth\Support\ClientSignIn;
use Haztakki\Auth\Support\CurrentDevice;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\URL;
use Illuminate\Testing\TestResponse;

beforeEach(function (): void {
    Notification::fake();

    Config::set([
        'haztakki-auth.features.trusted_devices' => true,
        'haztakki-auth.trusted_devices.counts_as_second_factor' => true,
    ]);

    foreach (['web' => '', 'auth:token' => '/api'] as $middleware => $prefix) {
        Route::middleware($middleware === 'web' ? ['web', 'auth'] : [$middleware])->prefix($prefix)->group(function (): void {
            Route::get('/plain', fn (): string => 'allowed')->middleware(RequireSecondFactor::class);

            Route::get('/two-factor-only', fn (): string => 'allowed')->middleware(RequireSecondFactor::using(requiresTwoFactor: true));

            Route::get('/untrusted', fn (): string => 'allowed')->middleware(RequireSecondFactor::using(allowsTrustedDevice: false));

            Route::post('/password-confirmation', function (Request $request): string {
                App::make(IdentityConfirmationService::class)->confirmPassword($request->user(), 'password');

                return 'confirmed';
            });

            Route::post('/trust', function (Request $request): string {
                App::make(TrustedDeviceService::class)->trust($request->user());

                return 'trusted';
            });
        });
    }

    $this->key = new DpopKey;

    $this->user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();
});

function signInApplication(bool $trust, ?string $trustKey = null): ClientSignIn
{
    $service = fn () => App::make(SignInService::class)->forClient(test()->fakeClient(key: test()->key, trustKey: $trustKey));

    $started = $service()->attemptPassword(test()->user->email, 'password', null, signInRequest());

    if ($started->isSignedIn()) {
        return $started;
    }

    return $service()->completeTwoFactorChallenge((string) $started->challenge, currentOtp(), signInRequest(), $trust);
}

function callAsApplication(ClientSignIn $signIn, string $method, string $path): TestResponse
{
    return callWithToken($method, $path, (string) $signIn->token?->token, test()->key);
}

function trustThisBrowser(): void
{
    $trusted = test()
        ->actingAs(test()->user)
        ->post('/trust')
        ->assertOk()
        ->getCookie('trusted_device')
        ?->getValue();

    test()
        ->withCredentials()
        ->withCookie('trusted_device', (string) $trusted);

    test()->user->refresh();
}

it('names its options in the middleware string', function (): void {
    expect(RequireSecondFactor::using())
        ->toBe(RequireSecondFactor::class)
        ->and(RequireSecondFactor::using(requiresTwoFactor: true, allowsTrustedDevice: false))
        ->toBe(RequireSecondFactor::class.':requires_two_factor,refuses_trusted_device');
});

it('refuses an option it doesn\'t know', function (): void {
    App::make(RequireSecondFactor::class)->handle(Request::create('/'), fn (): never => throw new LogicException('Let through.'), 'strict');
})
    ->throws(InvalidArgumentException::class, 'RequireSecondFactor has no option [strict]. Use RequireSecondFactor::using().');

it('turns an account without two-factor away from a route that requires it, even once confirmed', function (): void {
    $user = User::factory()->create();

    $this->actingAs($user);

    $this->confirmIdentity($user, ConfirmationMethod::Passkey);

    $this->get('/plain')->assertSee('allowed');

    $this->get('/two-factor-only')->assertRedirect(URL::route('security.edit'));

    $this->getJson('/two-factor-only')
        ->assertForbidden()
        ->assertExactJson([
            'message' => 'Turn on two-factor authentication first.',
            'code' => 'two_factor_needed',
        ]);
});

it('tells an application without two-factor to turn it on', function (): void {
    $token = issueToken(User::factory()->create(), $this->key)->token;

    callWithToken('GET', '/api/two-factor-only', $token, $this->key)
        ->assertForbidden()
        ->assertJson(['code' => 'two_factor_needed']);
});

it('still asks an account with two-factor to confirm on a route that requires it', function (): void {
    $this->actingAs($this->user)
        ->getJson('/two-factor-only')
        ->assertStatus(423)
        ->assertJson(['method' => 'second_factor']);

    $this->confirmIdentity($this->user);

    $this->get('/two-factor-only')->assertSee('allowed');
});

it('lets nobody through to a route that requires two-factor before they\'re signed in', function (): void {
    Route::middleware(['web', RequireSecondFactor::using(requiresTwoFactor: true)])->get('/no-authentication', fn (): string => 'allowed');

    $this->getJson('/no-authentication')->assertUnauthorized();
});

it('still asks someone without a password for a second factor on a trusted device', function (): void {
    trustThisBrowser();

    updateColumns($this->user, ['password' => null]);

    $this->getJson('/plain')
        ->assertStatus(423)
        ->assertJson(['method' => 'second_factor']);
});

it('asks for a password instead of a code in a trusted browser', function (): void {
    trustThisBrowser();

    $this->get('/plain')->assertRedirect(URL::route('password.confirm'));

    $this->getJson('/plain')
        ->assertStatus(423)
        ->assertJson(['method' => 'password']);

    $this->post('/password-confirmation')->assertOk();

    $this->get('/plain')->assertSee('allowed');

    $this->getJson('/untrusted')
        ->assertStatus(423)
        ->assertJson(['method' => 'second_factor']);

    $this->user->forgetTrustedDevices();

    $this->getJson('/plain')
        ->assertStatus(423)
        ->assertJson(['method' => 'second_factor']);
});

it('counts no trusted browser with the setting or the feature off', function (string $setting): void {
    trustThisBrowser();

    $this->post('/password-confirmation')->assertOk();

    $this->get('/plain')->assertSee('allowed');

    Config::set($setting, false);

    $this->getJson('/plain')
        ->assertStatus(423)
        ->assertJson(['method' => 'second_factor']);
})
    ->with(['haztakki-auth.trusted_devices.counts_as_second_factor', 'haztakki-auth.features.trusted_devices']);

it('is off by default', function (): void {
    $defaults = require __DIR__.'/../../config/haztakki-auth.php';

    expect($defaults['trusted_devices']['counts_as_second_factor'])->toBeFalse();
});

it('asks for a password instead of a code in a trusted application', function (): void {
    $signIn = signInApplication(trust: true);

    callAsApplication($signIn, 'GET', '/api/plain')
        ->assertStatus(423)
        ->assertJson(['method' => 'password']);

    callAsApplication($signIn, 'POST', '/api/password-confirmation')->assertOk();

    callAsApplication($signIn, 'GET', '/api/plain')->assertSee('allowed');

    callAsApplication($signIn, 'GET', '/api/untrusted')
        ->assertStatus(423)
        ->assertJson(['method' => 'second_factor']);
});

it('remembers the trust an application signs in with, until the same date', function (): void {
    $first = signInApplication(trust: true);

    Date::setTestNow(Date::now()->addDays(20));

    $second = signInApplication(trust: false, trustKey: $first->trustKey);

    callAsApplication($second, 'POST', '/api/password-confirmation')->assertOk();

    callAsApplication($second, 'GET', '/api/plain')->assertSee('allowed');

    Date::setTestNow(Date::now()->addDays(11));

    callAsApplication($second, 'GET', '/api/plain')
        ->assertStatus(423)
        ->assertJson(['method' => 'second_factor']);
});

it('counts no application that wasn\'t trusted', function (): void {
    $signIn = signInApplication(trust: false);

    callAsApplication($signIn, 'POST', '/api/password-confirmation')->assertOk();

    callAsApplication($signIn, 'GET', '/api/plain')
        ->assertStatus(423)
        ->assertJson(['method' => 'second_factor']);

    expect(DeviceSession::query()->sole())
        ->trusted_until->toBeNull()
        ->trust_signature->toBeNull();
});

it('stops counting an application once its trust ends', function (): void {
    $signIn = signInApplication(trust: true);

    callAsApplication($signIn, 'POST', '/api/password-confirmation')->assertOk();

    $this->user->fresh()?->forgetTrustedDevices();

    callAsApplication($signIn, 'GET', '/api/plain')
        ->assertStatus(423)
        ->assertJson(['method' => 'second_factor']);
});

it('believes no later date written on the token', function (): void {
    $signIn = signInApplication(trust: true);

    updateColumns(DeviceSession::query()->sole(), ['trusted_until' => Date::now()->addYear()]);

    callAsApplication($signIn, 'GET', '/api/plain')->assertJson(['method' => 'second_factor']);
});

it('keeps an application counting when its trust key is renewed, and not without one', function (bool $sendsKey, string $method): void {
    Route::middleware('auth:token')->post('/api/sign-out-others', function (Request $request): string {
        App::make(AccountSecurityService::class)->signOutOtherDevices($request->user(), CurrentDevice::for($request->user()), SignOutReason::SignedOut);

        return 'done';
    });

    $signIn = signInApplication(trust: true);

    $url = 'https://example.test/api/sign-out-others';

    $token = (string) $signIn->token?->token;

    $this->call('POST', $url, $sendsKey ? ['trust_key' => $signIn->trustKey] : [], server: [
        'HTTP_AUTHORIZATION' => 'DPoP '.$token,
        'HTTP_DPOP' => $this->key->proof('POST', $url, accessToken: $token),
        'HTTP_ACCEPT' => 'application/json',
    ])->assertOk();

    callAsApplication($signIn, 'GET', '/api/plain')
        ->assertStatus(423)
        ->assertJson(['method' => $method]);
})
    ->with([
        'with its trust key' => [true, 'password'],
        'without it' => [false, 'second_factor'],
    ]);

it('counts no trusted browser after a password reset by email, until a second factor is used', function (): void {
    trustThisBrowser();

    updateColumns($this->user, ['password_reset_at' => Date::now()]);

    $this->post('/password-confirmation')->assertOk();

    $this->getJson('/plain')
        ->assertStatus(423)
        ->assertJson(['method' => 'second_factor']);

    // Choosing another password proves no more than the reset did.
    App::make(PasswordService::class)->change($this->user, 'a-new-password-123');

    expect($this->user->fresh()?->wasPasswordResetByEmail())->toBeTrue();

    App::make(IdentityConfirmationService::class)->confirmTwoFactorCode($this->user, currentOtp());

    expect($this->user->fresh()?->wasPasswordResetByEmail())->toBeFalse();
});

it('forgets a password reset by email once the password changes on an account without two-factor', function (): void {
    $user = User::factory()->create(['password_reset_at' => Date::now()]);

    App::make(PasswordService::class)->change($user, 'a-new-password-123');

    expect($user->fresh()?->wasPasswordResetByEmail())->toBeFalse();
});

it('counts no trusted device while impersonating', function (): void {
    trustThisBrowser();

    $this->getJson('/plain')->assertJson(['method' => 'password']);

    $this->mock(ImpersonationService::class)
        ->shouldReceive([
            'isImpersonating' => true,
            'impersonator' => User::factory()->create(),
        ]);

    $this->getJson('/plain')
        ->assertStatus(423)
        ->assertJson(['method' => 'second_factor']);
});

it('never shows what a token keeps about its trust', function (): void {
    signInApplication(trust: true);

    expect(DeviceSession::query()->sole()->toArray())->not->toHaveKeys(['trusted_until', 'trust_signature']);
});
