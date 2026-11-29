<?php

declare(strict_types=1);

use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Tests\Fixtures\FakeSmsTransport;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Validation\ValidationException;

test('the right password signs in and remembers the device', function () {
    Notification::fake();

    $user = User::factory()
        ->create();

    $result = App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());

    expect($result)->toBe(SignInResult::SignedIn)
        ->and(Auth::id())->toBe($user->getKey())
        ->and($user->recognisedDevices()->count())->toBe(1);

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

    expect($signInService->attemptPassword($user->email, 'password', true, Request::instance()))->toBe(SignInResult::TwoFactorRequired)
        ->and(Auth::check())->toBeFalse()
        ->and($signInService->challengedUser()?->is($user))->toBeTrue();
});

test('switching two-factor off signs a two-factor account straight in', function () {
    Config::set('haztakki-auth.features.two_factor', false);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    expect(App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance()))->toBe(SignInResult::SignedIn)
        ->and(Auth::id())->toBe($user->getKey());
});

test('a phone code signs in its owner', function () {
    $sms = App::instance(SmsTransport::class, new FakeSmsTransport);
    $user = User::factory()
        ->withPhone()
        ->create();

    App::make(SignInService::class)->sendPhoneCode('+358401234567');

    expect(App::make(SignInService::class)->attemptPhoneCode('+358401234567', $sms->lastCode(), false, Request::instance()))->toBe(SignInResult::SignedIn)
        ->and(Auth::id())->toBe($user->getKey());
});

test('a wrong phone code is refused', function () {
    App::instance(SmsTransport::class, new FakeSmsTransport);
    User::factory()
        ->withPhone()
        ->create();
    $signInService = App::make(SignInService::class);

    $signInService->sendPhoneCode('+358401234567');

    expect(fn () => $signInService->attemptPhoneCode('+358401234567', '000000', false, Request::instance()))->toThrow(ValidationException::class)
        ->and(Auth::check())->toBeFalse();
});

test('a phone code still asks a two-factor account for its second factor', function () {
    $sms = App::instance(SmsTransport::class, new FakeSmsTransport);
    $user = User::factory()
        ->withPhone()
        ->withTwoFactor()
        ->create();
    $signInService = App::make(SignInService::class);

    App::make(SignInService::class)->sendPhoneCode('+358401234567');

    expect($signInService->attemptPhoneCode('+358401234567', $sms->lastCode(), false, Request::instance()))->toBe(SignInResult::TwoFactorRequired)
        ->and(Auth::check())->toBeFalse()
        ->and($signInService->challengedUser()?->is($user))->toBeTrue();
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

    expect(fn () => App::make(SignInService::class)->attemptPhoneCode('+358401234567', $sms->lastCode(), false, Request::instance()))->toThrow(ValidationException::class)
        ->and(Auth::check())->toBeFalse();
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
    ->throws(ValidationException::class, 'Please wait a minute before requesting another code.');

test('a two-factor challenge expires', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();
    $signInService = App::make(SignInService::class);

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());
    $this->travel(11)->minutes();

    expect($signInService->challengedUser())->toBeNull();
});

test('an email address signs in whatever its case', function () {
    $user = User::factory()
        ->create([
            'email' => 'Aino.Virtanen@Example.fi',
        ]);

    expect($user->email)->toBe('aino.virtanen@example.fi')
        ->and(App::make(SignInService::class)->attemptPassword('AINO.virtanen@example.FI', 'password', false, Request::instance()))->toBe(SignInResult::SignedIn);
});
