<?php

declare(strict_types=1);

use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Http\Controllers\CancelTwoFactorResetController;
use Haztakki\Auth\Notifications\SignInCode;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\OneTimeCodeService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TwoFactorResetService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Support\RequestDetails;
use Haztakki\Auth\Testing\FakeSmsTransport;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Validation\ValidationException;
use PragmaRX\Google2FA\Google2FA;

beforeEach(function (): void {
    Config::set('haztakki-auth.sign_in.timebox_in_microseconds', 0);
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

    attemptTimes(5, fn (): mixed => $oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::SmsSignIn, '000000'));

    $oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::SmsSignIn, '000000');
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('one device can ask for only three sign-in codes a minute', function () {
    App::instance(SmsTransport::class, new FakeSmsTransport);
    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    foreach (['+358401111111', '+358402222222', '+358403333333'] as $phone) {
        $oneTimeCodeService->sendSmsSignInCode($phone);
    }

    $oneTimeCodeService->sendSmsSignInCode('+358404444444');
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
    attemptTimes(6, fn (): mixed => $oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::SmsSignIn, '000000'));
    Request::instance()->server->set('REMOTE_ADDR', '203.0.113.2');

    expect($oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::SmsSignIn, '000000'))->toBeNull();
});

test('one account can send only three phone codes a minute from profile saves', function () {
    App::instance(SmsTransport::class, new FakeSmsTransport);

    $user = User::factory()
        ->create();

    $profileService = App::make(ProfileService::class);
    $this->confirmIdentity($user, ConfirmationMethod::Password);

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
        'haztakki-auth.throttle.limiters.phone_confirmations_daily.max_attempts' => 2,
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

test('a number can only be sent so many SMS messages a day, whether or not it is registered', function (bool $registered) {
    Config::set('haztakki-auth.throttle.limiters.sms_per_number.max_attempts', 1);
    App::instance(SmsTransport::class, new FakeSmsTransport);

    if ($registered) {
        User::factory()
            ->withPhone()
            ->create();
    }

    $oneTimeCodeService = App::make(OneTimeCodeService::class);
    $oneTimeCodeService->sendSmsSignInCode('+358401234567');

    $this->travel(2)->minutes();
    $oneTimeCodeService->sendSmsSignInCode('+358401234567');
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

test('a wrong code at the two-factor challenge counts once', function () {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    $twoFactorService = App::make(TwoFactorService::class);

    attemptTimes(4, fn (): bool => $twoFactorService->verifyCodeOrRecoveryCode($user, '000000'));

    expect($twoFactorService->verifyCodeOrRecoveryCode($user, (new Google2FA)->getCurrentOtp('TESTSECRET234567')))->toBeTrue();
});

test('password guesses from many addresses are limited per account', function () {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);

    Config::set('haztakki-auth.throttle.limiters.sign_in_account.max_attempts', 3);

    foreach (['10.0.0.1', '10.0.0.2', '10.0.0.3'] as $ip) {
        attemptTimes(1, fn (): SignInResult => $signInService->attemptPassword($user->email, 'wrong', false, Illuminate\Http\Request::create('/', 'POST', server: ['REMOTE_ADDR' => $ip])));
    }

    $signInService->attemptPassword($user->email, 'password', false, Illuminate\Http\Request::create('/', 'POST', server: ['REMOTE_ADDR' => '10.0.0.4']));
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('asking for sign-in codes does not use up new device codes', function () {
    Notification::fake();
    Config::set('haztakki-auth.throttle.limiters.email_codes_per_address.max_attempts', 1);

    $user = User::factory()
        ->create();

    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    $oneTimeCodeService->sendEmailSignInCode($user->email);
    $oneTimeCodeService->sendNewDeviceCode($user);

    Notification::assertSentToTimes($user, SignInCode::class, 2);
});

test('a locked account refuses even the right password, pointing to other ways in', function () {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);

    Config::set('haztakki-auth.throttle.limiters.sign_in_account.max_attempts', 2);

    foreach (['10.0.0.1', '10.0.0.2'] as $ip) {
        attemptTimes(1, fn (): SignInResult => $signInService->attemptPassword($user->email, 'wrong', false, Illuminate\Http\Request::create('/', 'POST', server: ['REMOTE_ADDR' => $ip])));
    }

    $signInService->attemptPassword($user->email, 'password', false, Illuminate\Http\Request::create('/', 'POST', server: ['REMOTE_ADDR' => '10.0.0.3']));
})
    ->throws(ValidationException::class, 'reset your password');

test('right passwords do not count towards locking the account', function () {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);

    Config::set('haztakki-auth.throttle.limiters.sign_in_account.max_attempts', 2);

    foreach (range(1, 3) as $ignored) {
        $signInService->attemptPassword($user->email, 'password', false, Request::instance());
        Auth::logout();
    }

    expect($signInService->attemptPassword($user->email, 'password', false, Request::instance()))->toBe(SignInResult::SignedIn);
});

test('one IP address can only ask for so many SMS codes a day', function () {
    $this->fakeSms();
    Config::set('haztakki-auth.throttle.limiters.sms_per_ip.max_attempts', 2);
    Config::set('haztakki-auth.throttle.limiters.one_time_code_requests.max_attempts', 100);

    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    $oneTimeCodeService->sendSmsSignInCode('+358401111111');
    $oneTimeCodeService->sendSmsSignInCode('+358402222222');
    $oneTimeCodeService->sendSmsSignInCode('+358403333333');
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('the daily limit on new device codes is shown, not swallowed', function () {
    Notification::fake();
    Config::set('haztakki-auth.features.new_device_verification', true);
    Config::set('haztakki-auth.throttle.limiters.email_codes_per_address.max_attempts', 0);

    $user = User::factory()
        ->create();

    App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('an IPv4 address written as IPv6 counts as itself', function () {
    expect(RequestDetails::throttleAddress('::ffff:1.2.3.4'))
        ->toBe('1.2.3.4')
        ->and(RequestDetails::throttleAddress('2001:db8:1:2:3:4:5:6'))
        ->toBe('2001:db8:1:2::/64');
});

test('invisible characters in the address share its sign-in limit', function () {
    $user = User::factory()->create(['email' => 'ada@example.com']);
    $signInService = App::make(SignInService::class);

    Config::set('haztakki-auth.throttle.limiters.sign_in_account.max_attempts', 2);

    attemptTimes(1, fn (): SignInResult => $signInService->attemptPassword("a\u{034F}da@example.com", 'wrong', false, Illuminate\Http\Request::create('/', 'POST', server: ['REMOTE_ADDR' => '10.0.0.1'])));
    attemptTimes(1, fn (): SignInResult => $signInService->attemptPassword("ad\u{200B}a@example.com", 'wrong', false, Illuminate\Http\Request::create('/', 'POST', server: ['REMOTE_ADDR' => '10.0.0.2'])));

    $signInService->attemptPassword($user->email, 'password', false, Illuminate\Http\Request::create('/', 'POST', server: ['REMOTE_ADDR' => '10.0.0.3']));
})
    ->throws(ValidationException::class, 'Too many attempts.');

test('limiters without their own tests stop the next attempt', function (string $limiter, Closure $attempt) {
    Notification::fake();
    Config::set("haztakki-auth.throttle.limiters.{$limiter}.max_attempts", 1);

    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create(['pending_email' => 'new@example.com']);

    attemptTimes(1, fn (): mixed => $attempt($user));

    expect(fn (): mixed => $attempt($user))->toThrow(ValidationException::class, 'Too many attempts');
})
    ->with([
        'identity confirmations' => ['identity_confirmations', fn (User $user): mixed => App::make(IdentityConfirmationService::class)->confirmPassword($user, 'wrong')],
        'daily identity confirmations' => ['identity_confirmations_daily', fn (User $user): mixed => App::make(IdentityConfirmationService::class)->confirmPassword($user, 'wrong')],
        'password resets' => ['password_resets', fn (User $user): mixed => App::make(PasswordService::class)->reset(['email' => $user->email, 'password' => 'a-new-password-123', 'password_confirmation' => 'a-new-password-123', 'token' => 'bogus'], false, Request::instance())],
        'email changes' => ['email_changes', fn (User $user): mixed => App::make(ProfileService::class)->resendEmailChangeConfirmation($user)],
        'email verifications' => ['email_verifications', fn (User $user): mixed => App::make(ProfileService::class)->resendEmailVerification($user)],
    ]);

test('two-factor reset requests are limited', function () {
    Notification::fake();
    Config::set('haztakki-auth.throttle.limiters.two_factor_reset.max_attempts', 1);
    Config::set('haztakki-auth.features.two_factor_reset', true);
    Route::post('/two-factor/reset/{user}/cancel', CancelTwoFactorResetController::class)->name('two-factor.reset.cancel');

    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    $twoFactorResetService = App::make(TwoFactorResetService::class);

    App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());
    $twoFactorResetService->request();
    $twoFactorResetService->cancel($user->fresh());

    expect(fn (): mixed => $twoFactorResetService->request())->toThrow(ValidationException::class, 'Too many attempts');
});

test('two-factor guesses from many addresses are limited per account', function (string $limiter) {
    Config::set("haztakki-auth.throttle.limiters.{$limiter}.max_attempts", 3);

    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    $twoFactorService = App::make(TwoFactorService::class);

    foreach (['203.0.113.1', '203.0.113.2', '203.0.113.3'] as $ip) {
        Request::instance()->server->set('REMOTE_ADDR', $ip);
        attemptTimes(1, fn (): bool => $twoFactorService->verify($user, '000000'));
    }

    Request::instance()->server->set('REMOTE_ADDR', '203.0.113.4');

    $twoFactorService->verify($user, (new Google2FA)->getCurrentOtp('TESTSECRET234567'));
})
    ->with(['two_factor_account', 'two_factor_account_daily'])
    ->throws(ValidationException::class, 'Too many attempts.');
