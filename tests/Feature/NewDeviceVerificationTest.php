<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\FirstFactor;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Events\SignedInFromNewDevice;
use Haztakki\Auth\Notifications\UnrecognisedSignIn;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Validation\ValidationException;

beforeEach(function () {
    Notification::fake();
    Config::set('haztakki-auth.features.new_device_verification', true);
});

test('a sign-in from a new device waits for an emailed code', function () {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);

    expect($signInService->attemptPassword($user->email, 'password', false, Request::instance()))
        ->toBe(SignInResult::DeviceVerificationRequired)
        ->and(Auth::check())
        ->toBeFalse()
        ->and($signInService->twoFactorChallengedUser())
        ->toBeNull()
        ->and($signInService->deviceChallengedUser()?->is($user))
        ->toBeTrue();

    $signInService->completeDeviceVerification($this->emailedCode($user, OneTimeCodePurpose::NewDevice), Request::instance());

    expect(Auth::id())->toBe($user->getKey());
});

test('a wrong device code is refused', function () {
    $user = User::factory()
        ->create();

    App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());
    App::make(SignInService::class)->completeDeviceVerification('000000', Request::instance());
})
    ->throws(ValidationException::class);

test('a device that has signed in before isn\'t asked again', function () {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);
    $signInService->attemptPassword($user->email, 'password', false, Request::instance());
    $signInService->completeDeviceVerification($this->emailedCode($user, OneTimeCodePurpose::NewDevice), Request::instance());

    $deviceId = $user->recognisedDevices()->sole()->device_id;
    $signInService->signOut();

    Request::instance()->cookies->set('device_id', $deviceId);

    expect($signInService->attemptPassword($user->email, 'password', false, Request::instance()))->toBe(SignInResult::SignedIn);
});

test('two-factor accounts are left to two-factor', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    expect(App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance()))->toBe(SignInResult::TwoFactorRequired);
});

test('submitting the sign-in twice still asks for the code', function () {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());

    expect($signInService->attemptPassword($user->email, 'password', false, Request::instance()))->toBe(SignInResult::DeviceVerificationRequired);
});

test('the check works with sign-in alerts off', function () {
    Config::set('haztakki-auth.features.sign_in_alerts', false);

    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);
    $signInService->attemptPassword($user->email, 'password', false, Request::instance());
    $signInService->completeDeviceVerification($this->emailedCode($user, OneTimeCodePurpose::NewDevice), Request::instance());

    Notification::assertNotSentTo($user, UnrecognisedSignIn::class);

    $deviceId = $user->recognisedDevices()->sole()->device_id;
    $signInService->signOut();
    Request::instance()->cookies->set('device_id', $deviceId);

    expect($signInService->attemptPassword($user->email, 'password', false, Request::instance()))->toBe(SignInResult::SignedIn);
});

test('SignedInFromNewDevice fires with sign-in alert emails off', function () {
    Config::set('haztakki-auth.features.sign_in_alerts', false);
    Event::fake([SignedInFromNewDevice::class]);

    $user = User::factory()
        ->create();

    App::make(SignInService::class)->beginSignIn($user, false, Request::instance(), FirstFactor::EmailLink);

    Event::assertDispatched(SignedInFromNewDevice::class);
    Notification::assertNotSentTo($user, UnrecognisedSignIn::class);
});

test('a first factor that proves the mailbox skips the new device check', function () {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);

    expect($signInService->beginSignIn($user, false, Request::instance(), FirstFactor::EmailLink))->toBe(SignInResult::SignedIn);

    $signInService->signOut();

    expect($signInService->beginSignIn($user, false, Request::instance(), FirstFactor::Custom))->toBe(SignInResult::DeviceVerificationRequired);
});

test('resending a device code after the sign-in expired asks to sign in again', function () {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);
    $signInService->attemptPassword($user->email, 'password', false, Request::instance());

    Date::setTestNow(Date::now()->addMinutes(11));

    expect(fn () => $signInService->resendDeviceVerification())->toThrow(ValidationException::class, 'This sign-in has expired.');
});

test('resending a device code sends a new one that works', function () {
    $user = User::factory()->create();
    $signInService = App::make(SignInService::class);

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());
    $first = $this->emailedCode($user, OneTimeCodePurpose::NewDevice);

    Date::setTestNow(Date::now()->addMinutes(2));
    $signInService->resendDeviceVerification();
    $second = $this->emailedCode($user, OneTimeCodePurpose::NewDevice);

    Notification::assertSentToTimes($user, Config::string('haztakki-auth.notifications.sign_in_code'), 2);

    $signInService->completeDeviceVerification($second, Request::instance());

    expect(Auth::id())
        ->toBe($user->getKey())
        ->and($first)
        ->toBeString();
});
