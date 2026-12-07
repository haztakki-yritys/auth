<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Notifications\SignInCode;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\AssertionFailedError;
use PHPUnit\Framework\ExpectationFailedException;

test('fakeSms keeps SMS messages and reads the code', function () {
    $sms = $this->fakeSms();

    $user = User::factory()
        ->withPhone('+358401234567')
        ->create();

    App::make(SignInService::class)->sendPhoneCode('+358401234567');

    $sms->assertSentTo('+358401234567');

    expect($sms->lastCode('+358401234567'))->toHaveLength(6)
        ->and($user->exists)->toBeTrue();
});

test('actingAsWithDevice records the device for the requests that follow', function () {
    $user = User::factory()
        ->create();

    Route::middleware('web')->get('/devices', fn (): int => $user->fresh()?->activeDevices()->count() ?? 0);
    Route::middleware('web')->get('/current', fn (): string => (string) $user->fresh()?->currentDevice()?->identifier());

    $device = $this->actingAsWithDevice($user)->recordedDevice($user);

    expect($device)->not->toBeNull();

    $this->get('/devices')->assertSee('1');
    $this->get('/current')->assertSee($device?->identifier() ?? 'missing');
});

test('security emails can be asserted by name or class', function () {
    Notification::fake();

    $user = User::factory()
        ->create();

    $user->changePassword('a-new-password-123');

    $this->assertSecurityEmailSent($user, 'password_changed');
    $this->assertSecurityEmailSent($user, PasswordChanged::class);
    $this->assertSecurityEmailNotSent($user, 'two_factor_changed');
});

test('emailedCode reads the last code sent by email', function () {
    Notification::fake();

    $user = User::factory()
        ->create();

    App::make(SignInService::class)->sendEmailCode($user->email);

    expect($this->emailedCode($user))->toHaveLength(6);
});

test('lastCode finds the code among other numbers in the message', function () {
    $sms = $this->fakeSms();

    $sms->send('+358401234567', 'Code 123456, valid for 10 minutes, from Web3 Inc');

    expect($sms->lastCode())->toBe('123456');
});

test('lastCode fails clearly when a message has no single code', function () {
    $sms = $this->fakeSms();

    $sms->send('+358401234567', 'Set up your account at https://example.com/invitation/1?expires=1767225600');

    $sms->lastCode();
})
    ->throws(ExpectationFailedException::class, 'no single 6-digit code');

test('twoFactorCode gives the current code from the authenticator app', function () {
    $user = User::factory()->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);
    $user->enableTwoFactor();
    $user->confirmTwoFactor($this->twoFactorCode($user));

    expect($user->fresh()?->hasTwoFactorEnabled())->toBeTrue();

    $this->assertSecurityLogged($user, 'two_factor_enabled');
    $this->assertSecurityNotLogged($user, 'two_factor_disabled');
});

test('emailedCode reads codes sent with the app\'s own notification class', function () {
    Notification::fake();

    $class = (new class(OneTimeCodePurpose::EmailSignIn, '') extends SignInCode {})::class;
    Config::set('haztakki-auth.notifications.sign_in_code', $class);

    $user = User::factory()
        ->create();

    App::make(SignInService::class)->sendEmailCode($user->email);

    Notification::assertSentTo($user, $class);

    expect($this->emailedCode($user))->toHaveLength(6);
});

test('asserting the log with a class that isn\'t a security event fails', function () {
    $this->assertSecurityNotLogged(User::factory()->create(), PasswordChanged::class);
})
    ->throws(AssertionFailedError::class, "isn't a security event");
