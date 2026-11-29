<?php

declare(strict_types=1);

use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Services\OneTimeCodeService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Tests\Fixtures\FakeSmsTransport;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Request;
use Illuminate\Validation\ValidationException;
use PragmaRX\Google2FA\Google2FA;

beforeEach(function (): void {
    Config::set('haztakki-auth.sign_in.timebox', 0);
});

/**
 * @param  callable(): mixed  $attempt
 */
function attemptTimes(int $times, callable $attempt): void
{
    foreach (range(1, $times) as $ignored) {
        try {
            $attempt();
        } catch (ValidationException) {
        }
    }
}

test('the right password is refused after five wrong ones', function () {
    $user = User::factory()
        ->create();
    $signInService = App::make(SignInService::class);

    attemptTimes(5, fn (): SignInResult => $signInService->attemptPassword($user->email, 'wrong', false, Request::instance()));

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('a successful sign-in starts the count again', function () {
    $user = User::factory()
        ->create();
    $signInService = App::make(SignInService::class);

    attemptTimes(4, fn (): SignInResult => $signInService->attemptPassword($user->email, 'wrong', false, Request::instance()));
    $signInService->attemptPassword($user->email, 'password', false, Request::instance());
    attemptTimes(4, fn (): SignInResult => $signInService->attemptPassword($user->email, 'wrong', false, Request::instance()));

    expect($signInService->attemptPassword($user->email, 'password', false, Request::instance()))->toBe(SignInResult::SignedIn);
});

test('the right authenticator code is refused after five wrong ones', function () {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();
    $twoFactorService = App::make(TwoFactorService::class);

    attemptTimes(5, fn (): bool => $twoFactorService->verify($user, '000000'));

    $twoFactorService->verify($user, (new Google2FA)->getCurrentOtp('TESTSECRET234567'));
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('recovery codes share the two-factor limit', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();
    $twoFactorService = App::make(TwoFactorService::class);

    attemptTimes(5, fn (): bool => $twoFactorService->verifyRecoveryCode($user, 'wrong'));

    $twoFactorService->verifyRecoveryCode($user, 'recovery-code-1');
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('sign-in codes for a phone number are refused after five wrong ones', function () {
    App::instance(SmsTransport::class, new FakeSmsTransport);
    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    attemptTimes(5, fn (): mixed => $oneTimeCodeService->verify('+358401234567', OneTimeCodePurpose::Login, '000000'));

    $oneTimeCodeService->verify('+358401234567', OneTimeCodePurpose::Login, '000000');
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('one device can ask for only three sign-in codes a minute', function () {
    App::instance(SmsTransport::class, new FakeSmsTransport);
    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    foreach (['+358401111111', '+358402222222', '+358403333333'] as $phone) {
        $oneTimeCodeService->sendLogin($phone);
    }

    $oneTimeCodeService->sendLogin('+358404444444');
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('one device can ask for only three reset links a minute', function () {
    $passwordService = App::make(PasswordService::class);

    foreach (range(1, 3) as $ignored) {
        $passwordService->sendResetLink('nobody@example.com', Request::instance());
    }

    $passwordService->sendResetLink('nobody@example.com', Request::instance());
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('the package does not throttle when the application turns it off', function () {
    Config::set('haztakki-auth.throttle.enabled', false);
    $user = User::factory()
        ->create();
    $signInService = App::make(SignInService::class);

    attemptTimes(5, fn (): SignInResult => $signInService->attemptPassword($user->email, 'wrong', false, Request::instance()));

    expect($signInService->attemptPassword($user->email, 'password', false, Request::instance()))->toBe(SignInResult::SignedIn);
});

test('guesses from one IP address do not lock the owner out of phone sign-in', function () {
    App::instance(SmsTransport::class, new FakeSmsTransport);
    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    Request::instance()->server->set('REMOTE_ADDR', '203.0.113.1');
    attemptTimes(6, fn (): mixed => $oneTimeCodeService->verify('+358401234567', OneTimeCodePurpose::Login, '000000'));
    Request::instance()->server->set('REMOTE_ADDR', '203.0.113.2');

    expect($oneTimeCodeService->verify('+358401234567', OneTimeCodePurpose::Login, '000000'))->toBeNull();
});

test('one account can send only three phone codes a minute from profile saves', function () {
    App::instance(SmsTransport::class, new FakeSmsTransport);
    $user = User::factory()
        ->create();
    $profileService = App::make(ProfileService::class);

    foreach (['+358401111111', '+358402222222', '+358403333333', '+358404444444'] as $phone) {
        $profileService->update($user, [
            'name' => $user->name,
            'email' => $user->email,
            'phone' => $phone,
        ]);
    }
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('accented spellings of an email address share one sign-in limit', function () {
    $user = User::factory()
        ->create([
            'email' => 'aino@example.fi',
        ]);
    $signInService = App::make(SignInService::class);

    attemptTimes(5, fn (): SignInResult => $signInService->attemptPassword('äino@example.fi', 'wrong', false, Request::instance()));

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('an account can only send so many phone codes a day', function () {
    Config::set([
        'haztakki-auth.throttle.limiters.phone_codes.max_attempts' => 100,
        'haztakki-auth.throttle.limiters.phone_codes_daily.max_attempts' => 2,
    ]);
    App::instance(SmsTransport::class, new FakeSmsTransport);
    $user = User::factory()
        ->create([
            'pending_phone' => '+358401234567',
        ]);
    $profileService = App::make(ProfileService::class);

    foreach (range(1, 2) as $day) {
        $this->travel(2)->minutes();
        $profileService->resendPhoneVerification($user);
    }

    $this->travel(2)->minutes();
    $profileService->resendPhoneVerification($user);
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('a number can only be texted so many times a day, whether or not it is registered', function (bool $registered) {
    Config::set('haztakki-auth.throttle.limiters.texts_per_number.max_attempts', 1);
    App::instance(SmsTransport::class, new FakeSmsTransport);

    if ($registered) {
        User::factory()
            ->withPhone()
            ->create();
    }

    $oneTimeCodeService = App::make(OneTimeCodeService::class);
    $oneTimeCodeService->sendLogin('+358401234567');

    $this->travel(2)->minutes();
    $oneTimeCodeService->sendLogin('+358401234567');
})
    ->with([
        'registered' => true,
        'unregistered' => false,
    ])
    ->throws(ValidationException::class, 'Too many attempts.');

test('wrong two-factor codes from one address do not lock out another', function () {
    Config::set('haztakki-auth.throttle.limiters.two_factor.max_attempts', 1);
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();
    $twoFactorService = App::make(TwoFactorService::class);

    Request::instance()->server->set('REMOTE_ADDR', '203.0.113.7');
    $twoFactorService->verify($user, '000000');

    Request::instance()->server->set('REMOTE_ADDR', '198.51.100.23');

    expect($twoFactorService->verify($user, (new Google2FA)->getCurrentOtp('TESTSECRET234567')))->toBeTrue();
});
