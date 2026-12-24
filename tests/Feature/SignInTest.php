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

it('signs in with the right password and remembers the device', function (): void {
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

it('refuses a wrong password', function (): void {
    $user = User::factory()
        ->create();

    App::make(SignInService::class)->attemptPassword($user->email, 'wrong', false, Request::instance());
})
    ->throws(ValidationException::class);

it('challenges two-factor accounts before signing in', function (): void {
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

it('signs a two-factor account straight in when two-factor is switched off', function (): void {
    Config::set('haztakki-auth.features.two_factor', false);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    expect(App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance()))
        ->toBe(SignInResult::SignedIn)
        ->and(Auth::id())
        ->toBe($user->getKey());
});

it('signs the owner in with a phone code', function (): void {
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

it('refuses a wrong phone code', function (): void {
    App::instance(SmsTransport::class, new FakeSmsTransport);

    User::factory()
        ->withPhone()
        ->create();

    $signInService = App::make(SignInService::class);

    $signInService->sendPhoneCode('+358401234567');

    expect(fn (): mixed => $signInService->attemptPhoneCode('+358401234567', '000000', false, Request::instance()))
        ->toThrow(ValidationException::class)
        ->and(Auth::check())
        ->toBeFalse();
});

it('still asks a two-factor account for its second factor after a phone code', function (): void {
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

it('refuses a phone code once its number has left the account', function (): void {
    $sms = App::instance(SmsTransport::class, new FakeSmsTransport);

    $user = User::factory()
        ->withPhone()
        ->create();

    App::make(SignInService::class)->sendPhoneCode('+358401234567');

    updateColumns($user, [
        'phone' => null,
        'phone_verified_at' => null,
    ]);

    expect(fn (): mixed => App::make(SignInService::class)->attemptPhoneCode('+358401234567', $sms->lastCode(), false, Request::instance()))
        ->toThrow(ValidationException::class)
        ->and(Auth::check())
        ->toBeFalse();
});

it('refuses asking twice for a sign-in code for unregistered numbers too', function (bool $registered): void {
    App::instance(SmsTransport::class, new FakeSmsTransport);

    Date::setTestNow(Date::now()->startOfSecond());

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

it('expires a two-factor challenge', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $signInService = App::make(SignInService::class);

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());

    $this->travel(11)->minutes();

    expect($signInService->twoFactorChallengedUser())->toBeNull();
});

it('signs in an email address whatever its case', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'Aino.Virtanen@Example.fi',
        ]);

    expect($user->email)
        ->toBe('aino.virtanen@example.fi')
        ->and(App::make(SignInService::class)->attemptPassword('AINO.virtanen@example.FI', 'password', false, Request::instance()))
        ->toBe(SignInResult::SignedIn);
});

it('only sends a phone code to a number in international format', function (): void {
    $this->fakeSms();

    App::make(SignInService::class)->sendPhoneCode('+358401234567 ');
})
    ->throws(ValidationException::class);

it('checks an unknown address against a dummy hash kept between requests', function (): void {
    expect(fn (): mixed => App::make(SignInService::class)->attemptPassword('nobody@example.com', 'password', false, Request::instance()))->toThrow(ValidationException::class);

    $dummyHash = Cache::get('sign-in.dummy-hash');

    expect(fn (): mixed => App::make(SignInService::class)->attemptPassword('nobody-else@example.com', 'password', false, Request::instance()))->toThrow(ValidationException::class);

    expect($dummyHash)
        ->toBeString()
        ->and(Cache::get('sign-in.dummy-hash'))
        ->toBe($dummyHash);
});

it('drops a challenge started before the password changed', function (): void {
    Notification::fake();

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $signInService = App::make(SignInService::class);

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());

    updateColumns($user, ['password' => 'a-new-password-123']);

    expect($signInService->twoFactorChallengedUser())->toBeNull();
});

it('renews the device cookie on each sign-in', function (): void {
    $user = User::factory()
        ->create();

    $deviceId = (string) Str::uuid();

    Request::instance()->cookies->set('device_id', $deviceId);

    App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());

    expect(Cookie::queued('device_id')?->getValue())->toBe($deviceId);
});

it('finds a country for an IPv4 address written as IPv6', function (): void {
    expect(App::make(CountryService::class)->countryCode('::ffff:8.8.8.8'))->toBe('EE');
});

it('records a passkey sign-in like any other and cancels a two-factor reset', function (): void {
    Notification::fake();

    $user = User::factory()
        ->withTwoFactor()
        ->create(['two_factor_reset_requested_at' => Date::now()]);

    Auth::login($user);

    $request = Illuminate\Http\Request::create(URL::route('passkey.login'), 'POST', server: ['HTTP_ACCEPT' => 'application/json']);

    $response = App::make(PasskeyLoginResponse::class)->toResponse($request);

    expect($response)
        ->toBeInstanceOf(JsonResponse::class)
        ->and($user->recognisedDevices()->count())
        ->toBe(1)
        ->and($user->fresh()?->two_factor_reset_requested_at)
        ->toBeNull();

    Notification::assertSentTo($user, UnrecognisedSignIn::class);
});

it('redirects a passkey sign-in without JSON', function (): void {
    Auth::login(User::factory()->create());

    $response = App::make(PasskeyLoginResponse::class)->toResponse(Illuminate\Http\Request::create(URL::route('passkey.login'), 'POST'));

    expect($response)->toBeInstanceOf(RedirectResponse::class);
});

it('never sends private addresses for a country lookup', function (): void {
    expect(App::make(CountryService::class)->countryCode('10.0.0.1'))->toBeNull();

    Http::assertNothingSent();
});

it('skips country lookups when they are switched off', function (): void {
    Config::set('haztakki-auth.countries.url', null);

    expect(App::make(CountryService::class)->countryCode('8.8.8.8'))->toBeNull();

    Http::assertNothingSent();
});

it('signs out with the sign-out controller and goes to the login page', function (): void {
    Route::middleware('web')->post('/sign-out', SignOutController::class);

    $this->actingAs(User::factory()->create())
        ->post('/sign-out')
        ->assertRedirect(URL::route('login'));

    expect(Auth::check())->toBeFalse();
});

it('sends a verified person home from pages for unverified people', function (bool $verified): void {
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
