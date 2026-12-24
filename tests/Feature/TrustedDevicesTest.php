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

beforeEach(function (): void {
    Notification::fake();

    Config::set('haztakki-auth.features.trusted_devices', true);

    Route::middleware('web')->group(function (): void {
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
            'code' => currentOtp(),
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

it('skips the two-factor code on a trusted device', function (): void {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    newBrowserWith($trusted);

    $this->postJson('/sign-in', ['email' => $this->user->email])->assertSee('SignedIn');

    $this->assertSecurityLogged($this->user, 'device_trusted');
});

it('doesn\'t trust a device unless the person asks', function (): void {
    $response = signInWithCode(trust: false);

    expect($response->getCookie('trusted_device'))->toBeNull();
});

it('stops trusting other devices when the password changes', function (): void {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    $this->user->fresh()?->changePassword('a-new-password-123');

    newBrowserWith($trusted);

    $this->postJson('/sign-in', ['email' => $this->user->email, 'password' => 'a-new-password-123'])->assertSee('TwoFactorRequired');
});

it('asks for a code again after forgetting trusted devices', function (): void {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    $this->user->fresh()?->forgetTrustedDevices();

    newBrowserWith($trusted);

    $this->postJson('/sign-in', ['email' => $this->user->email])->assertSee('TwoFactorRequired');
});

it('ignores trust with the feature off', function (): void {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    Config::set('haztakki-auth.features.trusted_devices', false);

    newBrowserWith($trusted);

    $this->postJson('/sign-in', ['email' => $this->user->email])->assertSee('TwoFactorRequired');
});

it('doesn\'t accept a trusted device cookie for another account', function (): void {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    $otherUser = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    newBrowserWith($trusted);

    $this->postJson('/sign-in', ['email' => $otherUser->email])->assertSee('TwoFactorRequired');
});

it('stops trusting a device after the trust duration', function (): void {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    Date::setTestNow(Date::now()->addDays(31));

    newBrowserWith($trusted);

    $this->postJson('/sign-in', ['email' => $this->user->email])->assertSee('TwoFactorRequired');
});

it('refuses a changed trusted device cookie', function (): void {
    $trusted = (string) signInWithCode(trust: true)
        ->getCookie('trusted_device')
        ?->getValue();

    newBrowserWith($trusted.'x');

    $this->postJson('/sign-in', ['email' => $this->user->email])->assertSee('TwoFactorRequired');
});

it('does nothing when forgetting every device with nothing to forget', function (): void {
    Config::set('haztakki-auth.features.trusted_devices', false);

    $user = User::factory()->create(['trusted_devices_token' => null]);

    App::make(TrustedDeviceService::class)->forgetAllDevices($user);

    expect(Cookie::queued('trusted_device'))->toBeNull();
});

it('keeps the device in use trusted after a password change', function (): void {
    signInWithCode(trust: true);

    $this->user->fresh()?->changePassword('a-new-password-123');

    expect(Cookie::queued('trusted_device'))->not->toBeNull();
});

it('doesn\'t send a trusted-device cookie to an administrator\'s browser while impersonating', function (): void {
    Config::set('haztakki-auth.features.impersonation', true);

    $administrator = User::factory()->create();

    Auth::login($administrator);

    App::make(ImpersonationService::class)->start($administrator, $this->user);

    App::make(TrustedDeviceService::class)->forgetOtherDevices($this->user);

    expect(Cookie::queued('trusted_device'))->toBeNull();
});

it('signs straight in on a password reset on a trusted device, as before', function (): void {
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
