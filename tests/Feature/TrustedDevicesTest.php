<?php

declare(strict_types=1);

use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TrustedDeviceService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use PragmaRX\Google2FA\Google2FA;

beforeEach(function () {
    Notification::fake();
    Config::set('haztakki-auth.features.trusted_devices', true);

    Route::middleware('web')->group(function () {
        Route::post('/sign-in', fn (Request $request, SignInService $signInService): string => $signInService->attemptPassword($request->string('email')->toString(), $request->string('password', 'password')->toString(), false, $request)->name);

        Route::post('/two-factor', function (Request $request, SignInService $signInService): string {
            $signInService->completeTwoFactorChallenge($request->string('code')->toString(), $request, trustDevice: $request->boolean('trust'));

            return 'signed in';
        });
    });

    $this->user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();
});

function signInWithCode(bool $trust): TestResponse
{
    test()
        ->postJson('/sign-in', ['email' => test()->user->email])
        ->assertSee('TwoFactorRequired');

    Date::setTestNow(Date::now()->addMinute());

    return test()
        ->postJson('/two-factor', [
            'code' => (new Google2FA)->getCurrentOtp('TESTSECRET234567'),
            'trust' => $trust,
        ])
        ->assertSee('signed in');
}

function newBrowserWith(?string $trusted): void
{
    App::make('session')
        ->driver()
        ->flush();

    Auth::forgetGuards();
    test()->flushHeaders();

    test()->withCredentials();

    if ($trusted !== null) {
        test()->withCookie('trusted_device', $trusted);
    }
}

test('a trusted device skips the two-factor code', function () {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    newBrowserWith($trusted);

    $this->postJson('/sign-in', ['email' => $this->user->email])->assertSee('SignedIn');

    $this->assertSecurityLogged($this->user, 'device_trusted');
});

test('a device is not trusted unless the person asks', function () {
    $response = signInWithCode(trust: false);

    expect($response->getCookie('trusted_device'))->toBeNull();
});

test('changing the password stops other devices being trusted', function () {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    $this->user->fresh()?->changePassword('a-new-password-123');

    newBrowserWith($trusted);

    $this->postJson('/sign-in', ['email' => $this->user->email, 'password' => 'a-new-password-123'])->assertSee('TwoFactorRequired');
});

test('forgetting trusted devices asks for a code again', function () {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    $this->user->fresh()?->forgetTrustedDevices();

    newBrowserWith($trusted);

    $this->postJson('/sign-in', ['email' => $this->user->email])->assertSee('TwoFactorRequired');
});

test('trust is ignored with the feature off', function () {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    Config::set('haztakki-auth.features.trusted_devices', false);

    newBrowserWith($trusted);

    $this->postJson('/sign-in', ['email' => $this->user->email])->assertSee('TwoFactorRequired');
});

test('a trusted device cookie doesn\'t work for another account', function () {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    $other = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    newBrowserWith($trusted);

    $this->postJson('/sign-in', ['email' => $other->email])->assertSee('TwoFactorRequired');
});

test('a device stops being trusted after the trust duration', function () {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    Date::setTestNow(Date::now()->addDays(31));
    newBrowserWith($trusted);

    $this->postJson('/sign-in', ['email' => $this->user->email])->assertSee('TwoFactorRequired');
});

test('a changed trusted device cookie is refused', function () {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    newBrowserWith($trusted.'x');

    $this->postJson('/sign-in', ['email' => $this->user->email])->assertSee('TwoFactorRequired');
});

test('forgetting every device does nothing when there is nothing to forget', function () {
    Config::set('haztakki-auth.features.trusted_devices', false);

    $user = User::factory()->create(['trusted_devices_token' => null]);

    App::make(TrustedDeviceService::class)->forgetAllDevices($user);

    expect(Cookie::queued('trusted_device'))->toBeNull();
});

test('the device in use stays trusted after a password change', function () {
    signInWithCode(trust: true);

    $this->user->fresh()?->changePassword('a-new-password-123');

    expect(Cookie::queued('trusted_device'))->not->toBeNull();
});

test('a trusted-device cookie isn\'t sent to an admin\'s browser while impersonating', function () {
    Config::set('haztakki-auth.features.impersonation', true);

    $admin = User::factory()->create();
    Auth::login($admin);
    App::make(ImpersonationService::class)->start($admin, $this->user);

    App::make(TrustedDeviceService::class)->forgetOtherDevices($this->user);

    expect(Cookie::queued('trusted_device'))->toBeNull();
});

test('a password reset on a trusted device signs straight in, as before', function () {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    Route::middleware('web')->post('/reset', fn (Request $request): string => App::make(PasswordService::class)
        ->reset([
            'email' => $this->user->email,
            'password' => 'a-new-password-123',
            'password_confirmation' => 'a-new-password-123',
            'token' => Password::createToken($this->user->fresh()),
        ], false, $request)
        ->name);

    newBrowserWith($trusted);

    $this->postJson('/reset')->assertSee('SignedIn');

    expect(Cookie::queued('trusted_device'))->not->toBeNull();
});
