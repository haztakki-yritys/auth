<?php

declare(strict_types=1);

use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Http\Controllers\SignOutController;
use Haztakki\Auth\Http\Middleware\RedirectIfEmailVerified;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Services\CountryService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Testing\FakeSmsTransport;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\URL;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Laravel\Passkeys\Contracts\PasskeyLoginResponse;

test('the right password signs in and remembers the device', function () {
    Notification::fake();

    $user = User::factory()
        ->create();

    $result = App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());

    expect($result)
        ->toBe(SignInResult::SignedIn)
        ->and(Auth::id())
        ->toBe($user->getKey())
        ->and($user->recognisedDevices()->count())
        ->toBe(1);

    Notification::assertSentTo($user, UnrecognisedSignIn::class);
});

test('a wrong password is refused', function () {
    $user = User::factory()
        ->create();

    App::make(SignInService::class)->attemptPassword($user->email, 'wrong', false, Request::instance());
})
    ->throws(ValidationException::class);

test('two-factor accounts are challenged before signing in', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $signInService = App::make(SignInService::class);

    expect($signInService->attemptPassword($user->email, 'password', true, Request::instance()))
        ->toBe(SignInResult::TwoFactorRequired)
        ->and(Auth::check())
        ->toBeFalse()
        ->and($signInService->twoFactorChallengedUser()?->is($user))
        ->toBeTrue();
});

test('switching two-factor off signs a two-factor account straight in', function () {
    Config::set('haztakki-auth.features.two_factor', false);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    expect(App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance()))
        ->toBe(SignInResult::SignedIn)
        ->and(Auth::id())
        ->toBe($user->getKey());
});

test('a phone code signs in its owner', function () {
    $sms = App::instance(SmsTransport::class, new FakeSmsTransport);

    $user = User::factory()
        ->withPhone()
        ->create();

    App::make(SignInService::class)->sendPhoneCode('+358401234567');

    expect(App::make(SignInService::class)->attemptPhoneCode('+358401234567', $sms->lastCode(), false, Request::instance()))
        ->toBe(SignInResult::SignedIn)
        ->and(Auth::id())
        ->toBe($user->getKey());
});

test('a wrong phone code is refused', function () {
    App::instance(SmsTransport::class, new FakeSmsTransport);

    User::factory()
        ->withPhone()
        ->create();

    $signInService = App::make(SignInService::class);

    $signInService->sendPhoneCode('+358401234567');

    expect(fn () => $signInService->attemptPhoneCode('+358401234567', '000000', false, Request::instance()))
        ->toThrow(ValidationException::class)
        ->and(Auth::check())
        ->toBeFalse();
});

test('a phone code still asks a two-factor account for its second factor', function () {
    $sms = App::instance(SmsTransport::class, new FakeSmsTransport);

    $user = User::factory()
        ->withPhone()
        ->withTwoFactor()
        ->create();

    $signInService = App::make(SignInService::class);

    App::make(SignInService::class)->sendPhoneCode('+358401234567');

    expect($signInService->attemptPhoneCode('+358401234567', $sms->lastCode(), false, Request::instance()))
        ->toBe(SignInResult::TwoFactorRequired)
        ->and(Auth::check())
        ->toBeFalse()
        ->and($signInService->twoFactorChallengedUser()?->is($user))
        ->toBeTrue();
});

test('a phone code is refused once its number has left the account', function () {
    $sms = App::instance(SmsTransport::class, new FakeSmsTransport);

    $user = User::factory()
        ->withPhone()
        ->create();

    App::make(SignInService::class)->sendPhoneCode('+358401234567');

    $user->forceFill([
        'phone' => null,
        'phone_verified_at' => null,
    ])
        ->save();

    expect(fn () => App::make(SignInService::class)->attemptPhoneCode('+358401234567', $sms->lastCode(), false, Request::instance()))
        ->toThrow(ValidationException::class)
        ->and(Auth::check())
        ->toBeFalse();
});

test('asking twice for a sign-in code is refused for unregistered numbers too', function (bool $registered) {
    App::instance(SmsTransport::class, new FakeSmsTransport);

    if ($registered) {
        User::factory()
            ->withPhone()
            ->create();
    }

    $signInService = App::make(SignInService::class);
    $signInService->sendPhoneCode('+358401234567');
    $signInService->sendPhoneCode('+358401234567');
})
    ->with([
        'registered' => true,
        'unregistered' => false,
    ])
    ->throws(ValidationException::class, 'Please wait 60 seconds before asking for another code.');

test('a two-factor challenge expires', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $signInService = App::make(SignInService::class);

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());
    $this->travel(11)->minutes();

    expect($signInService->twoFactorChallengedUser())->toBeNull();
});

test('an email address signs in whatever its case', function () {
    $user = User::factory()
        ->create([
            'email' => 'Aino.Virtanen@Example.fi',
        ]);

    expect($user->email)
        ->toBe('aino.virtanen@example.fi')
        ->and(App::make(SignInService::class)->attemptPassword('AINO.virtanen@example.FI', 'password', false, Request::instance()))
        ->toBe(SignInResult::SignedIn);
});

test('a phone code is only sent to a number in international format', function () {
    $this->fakeSms();

    App::make(SignInService::class)->sendPhoneCode('+358401234567 ');
})
    ->throws(ValidationException::class);

test('an unknown address is checked against a dummy hash kept between requests', function () {
    expect(fn () => App::make(SignInService::class)->attemptPassword('nobody@example.com', 'password', false, Request::instance()))->toThrow(ValidationException::class);

    $dummyHash = Cache::get('sign-in.dummy-hash');

    expect(fn () => App::make(SignInService::class)->attemptPassword('nobody-else@example.com', 'password', false, Request::instance()))->toThrow(ValidationException::class);

    expect($dummyHash)
        ->toBeString()
        ->and(Cache::get('sign-in.dummy-hash'))
        ->toBe($dummyHash);
});

test('a challenge started before the password changed is dropped', function () {
    Notification::fake();

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $signInService = App::make(SignInService::class);
    $signInService->attemptPassword($user->email, 'password', false, Request::instance());

    $user->forceFill(['password' => 'a-new-password-123'])->save();

    expect($signInService->twoFactorChallengedUser())->toBeNull();
});

test('the device cookie is renewed on each sign-in', function () {
    $user = User::factory()
        ->create();

    $deviceId = (string) Str::uuid();
    Request::instance()->cookies->set('device_id', $deviceId);

    App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());

    expect(Cookie::queued('device_id')?->getValue())->toBe($deviceId);
});

test('a country is found for an IPv4 address written as IPv6', function () {
    expect(App::make(CountryService::class)->countryCode('::ffff:8.8.8.8'))->toBe('EE');
});

test('a passkey sign-in is recorded like any other and cancels a two-factor reset', function () {
    Notification::fake();

    $user = User::factory()
        ->withTwoFactor()
        ->create(['two_factor_reset_requested_at' => Date::now()]);

    Auth::login($user);

    $request = Illuminate\Http\Request::create('/passkeys/login', 'POST', server: ['HTTP_ACCEPT' => 'application/json']);
    $response = App::make(PasskeyLoginResponse::class)->toResponse($request);

    expect($response)
        ->toBeInstanceOf(JsonResponse::class)
        ->and($user->recognisedDevices()->count())
        ->toBe(1)
        ->and($user->fresh()?->two_factor_reset_requested_at)
        ->toBeNull();

    Notification::assertSentTo($user, UnrecognisedSignIn::class);
});

test('a passkey sign-in without JSON is redirected', function () {
    Auth::login(User::factory()->create());

    $response = App::make(PasskeyLoginResponse::class)->toResponse(Illuminate\Http\Request::create('/passkeys/login', 'POST'));

    expect($response)->toBeInstanceOf(RedirectResponse::class);
});

test('private addresses are never sent for a country lookup', function () {
    expect(App::make(CountryService::class)->countryCode('10.0.0.1'))->toBeNull();

    Http::assertNothingSent();
});

test('country lookups can be switched off', function () {
    Config::set('haztakki-auth.countries.url', null);

    expect(App::make(CountryService::class)->countryCode('8.8.8.8'))->toBeNull();

    Http::assertNothingSent();
});

test('the sign-out controller signs out and goes to the login page', function () {
    Route::middleware('web')->post('/sign-out', SignOutController::class);

    $this->actingAs(User::factory()->create())
        ->post('/sign-out')
        ->assertRedirect(URL::route('login'));

    expect(Auth::check())->toBeFalse();
});

test('a verified person is sent home from pages for unverified people', function (bool $verified) {
    Route::middleware(['web', RedirectIfEmailVerified::class])->get('/verify-notice', fn (): string => 'notice');

    $user = $verified
        ? User::factory()->create()
        : User::factory()
            ->unverified()
            ->create();

    $response = $this->actingAs($user)->get('/verify-notice');

    $verified ? $response->assertRedirect() : $response->assertSee('notice');
})
    ->with(['verified' => [true], 'unverified' => [false]]);
