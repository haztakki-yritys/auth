<?php

declare(strict_types=1);

use Haztakki\Auth\Contracts\SmsTransport;
use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Exceptions\CodeRecentlySentException;
use Haztakki\Auth\Exceptions\TooManyAttemptsException;
use Haztakki\Auth\Http\Controllers\CancelTwoFactorResetController;
use Haztakki\Auth\Notifications\SignInCode;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\OneTimeCodeService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\ProfileService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TwoFactorResetService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\RequestDetails;
use Haztakki\Auth\Testing\FakeSmsTransport;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\URL;
use Illuminate\Validation\ValidationException;
use Symfony\Component\HttpFoundation\Response;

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

it('refuses the right password after five wrong ones', function (): void {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);

    attemptTimes(5, fn (): SignInResult => $signInService->attemptPassword($user->email, 'wrong', false, Request::instance()));

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());
})
    ->throws(ValidationException::class, 'Too many attempts.');

it('starts the count again after a successful sign-in', function (): void {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);

    attemptTimes(4, fn (): SignInResult => $signInService->attemptPassword($user->email, 'wrong', false, Request::instance()));

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());

    attemptTimes(4, fn (): SignInResult => $signInService->attemptPassword($user->email, 'wrong', false, Request::instance()));

    expect($signInService->attemptPassword($user->email, 'password', false, Request::instance()))->toBe(SignInResult::SignedIn);
});

it('refuses the right authenticator code after five wrong ones', function (): void {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    $twoFactorService = App::make(TwoFactorService::class);

    attemptTimes(5, fn (): bool => $twoFactorService->verify($user, '000000'));

    $twoFactorService->verify($user, currentOtp());
})
    ->throws(ValidationException::class, 'Too many attempts.');

it('counts recovery codes against the two-factor limit', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $twoFactorService = App::make(TwoFactorService::class);

    attemptTimes(5, fn (): bool => $twoFactorService->verifyRecoveryCode($user, 'wrong'));

    $twoFactorService->verifyRecoveryCode($user, 'recovery-code-1');
})
    ->throws(ValidationException::class, 'Too many attempts.');

it('refuses sign-in codes for a phone number after five wrong ones', function (): void {
    App::instance(SmsTransport::class, new FakeSmsTransport);

    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    attemptTimes(5, fn (): mixed => $oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::SmsSignIn, '000000'));

    $oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::SmsSignIn, '000000');
})
    ->throws(ValidationException::class, 'Too many attempts.');

it('lets one device ask for only three sign-in codes a minute', function (): void {
    App::instance(SmsTransport::class, new FakeSmsTransport);

    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    foreach (['+358401111111', '+358402222222', '+358403333333'] as $phone) {
        $oneTimeCodeService->sendSmsSignInCode($phone);
    }

    $oneTimeCodeService->sendSmsSignInCode('+358404444444');
})
    ->throws(ValidationException::class, 'Too many attempts.');

it('lets one device ask for only three reset links a minute', function (): void {
    $passwordService = App::make(PasswordService::class);

    foreach (range(1, 3) as $ignored) {
        $passwordService->sendResetLink('nobody@example.com', Request::instance());
    }

    $passwordService->sendResetLink('nobody@example.com', Request::instance());
})
    ->throws(ValidationException::class, 'Too many attempts.');

it('does not throttle when the application turns it off', function (): void {
    Config::set('haztakki-auth.throttle.enabled', false);

    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);

    attemptTimes(5, fn (): SignInResult => $signInService->attemptPassword($user->email, 'wrong', false, Request::instance()));

    expect($signInService->attemptPassword($user->email, 'password', false, Request::instance()))->toBe(SignInResult::SignedIn);
});

it('does not lock the owner out of phone sign-in over guesses from one IP address', function (): void {
    App::instance(SmsTransport::class, new FakeSmsTransport);

    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    Request::instance()->server->set('REMOTE_ADDR', '203.0.113.1');

    attemptTimes(6, fn (): mixed => $oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::SmsSignIn, '000000'));

    Request::instance()->server->set('REMOTE_ADDR', '203.0.113.2');

    expect($oneTimeCodeService->verifySms('+358401234567', OneTimeCodePurpose::SmsSignIn, '000000'))->toBeNull();
});

it('lets one account send only three phone codes a minute from profile saves', function (): void {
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

it('gives accented spellings of an email address one sign-in limit', function (): void {
    $user = User::factory()
        ->create([
            'email' => 'aino@example.fi',
        ]);

    $signInService = App::make(SignInService::class);

    attemptTimes(5, fn (): SignInResult => $signInService->attemptPassword('äino@example.fi', 'wrong', false, Request::instance()));

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());
})
    ->throws(ValidationException::class, 'Too many attempts.');

it('lets an account send only so many phone codes a day', function (): void {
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

it('lets a number be sent only so many SMS messages a day, whether or not it is registered', function (bool $registered): void {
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

it('does not let wrong two-factor codes from one address lock out another', function (): void {
    Config::set('haztakki-auth.throttle.limiters.two_factor.max_attempts', 1);

    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    $twoFactorService = App::make(TwoFactorService::class);

    Request::instance()->server->set('REMOTE_ADDR', '203.0.113.7');

    $twoFactorService->verify($user, '000000');

    Request::instance()->server->set('REMOTE_ADDR', '198.51.100.23');

    expect($twoFactorService->verify($user, currentOtp()))->toBeTrue();
});

it('counts a wrong code at the two-factor challenge once', function (): void {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    $twoFactorService = App::make(TwoFactorService::class);

    attemptTimes(4, fn (): bool => $twoFactorService->verifyCodeOrRecoveryCode($user, '000000'));

    expect($twoFactorService->verifyCodeOrRecoveryCode($user, currentOtp()))->toBeTrue();
});

it('limits password guesses from many addresses per account', function (): void {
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

it('does not use up new device codes when asking for sign-in codes', function (): void {
    Notification::fake();

    Config::set('haztakki-auth.throttle.limiters.email_codes_per_address.max_attempts', 1);

    $user = User::factory()
        ->create();

    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    $oneTimeCodeService->sendEmailSignInCode($user->email);

    $oneTimeCodeService->sendNewDeviceCode($user);

    Notification::assertSentToTimes($user, SignInCode::class, 2);
});

it('refuses even the right password on a locked account, pointing to other ways in', function (): void {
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

it('does not count right passwords towards locking the account', function (): void {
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

it('lets one IP address ask for only so many SMS codes a day', function (): void {
    $this->fakeSms();

    Config::set('haztakki-auth.throttle.limiters.sms_per_ip.max_attempts', 2);

    Config::set('haztakki-auth.throttle.limiters.one_time_code_requests.max_attempts', 100);

    $oneTimeCodeService = App::make(OneTimeCodeService::class);

    $oneTimeCodeService->sendSmsSignInCode('+358401111111');

    $oneTimeCodeService->sendSmsSignInCode('+358402222222');

    $oneTimeCodeService->sendSmsSignInCode('+358403333333');
})
    ->throws(ValidationException::class, 'Too many attempts.');

it('shows the daily limit on new device codes instead of swallowing it', function (): void {
    Notification::fake();

    Config::set('haztakki-auth.features.new_device_verification', true);

    Config::set('haztakki-auth.throttle.limiters.email_codes_per_address.max_attempts', 0);

    $user = User::factory()
        ->create();

    App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());
})
    ->throws(ValidationException::class, 'Too many attempts.');

it('counts an IPv4 address written as IPv6 as itself', function (): void {
    expect(RequestDetails::throttleAddress('::ffff:1.2.3.4'))
        ->toBe('1.2.3.4')
        ->and(RequestDetails::throttleAddress('2001:db8:1:2:3:4:5:6'))
        ->toBe('2001:db8:1:2::/64');
});

it('applies an address\'s sign-in limit to its spellings with invisible characters', function (): void {
    $user = User::factory()->create(['email' => 'ada@example.com']);

    $signInService = App::make(SignInService::class);

    Config::set('haztakki-auth.throttle.limiters.sign_in_account.max_attempts', 2);

    attemptTimes(1, fn (): SignInResult => $signInService->attemptPassword("a\u{034F}da@example.com", 'wrong', false, Illuminate\Http\Request::create('/', 'POST', server: ['REMOTE_ADDR' => '10.0.0.1'])));

    attemptTimes(1, fn (): SignInResult => $signInService->attemptPassword("ad\u{200B}a@example.com", 'wrong', false, Illuminate\Http\Request::create('/', 'POST', server: ['REMOTE_ADDR' => '10.0.0.2'])));

    $signInService->attemptPassword($user->email, 'password', false, Illuminate\Http\Request::create('/', 'POST', server: ['REMOTE_ADDR' => '10.0.0.3']));
})
    ->throws(ValidationException::class, 'Too many attempts.');

it('stops the next attempt for limiters without their own tests', function (string $limiter, Closure $attempt): void {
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

it('limits two-factor reset requests', function (): void {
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

it('limits two-factor guesses from many addresses per account', function (string $limiter): void {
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

    $twoFactorService->verify($user, currentOtp());
})
    ->with(['two_factor_account', 'two_factor_account_daily'])
    ->throws(ValidationException::class, 'Too many attempts.');

it('counts the wait on a locked account in seconds, in the right plural form', function (int $seconds, string $wait): void {
    Date::setTestNow(Date::now()->startOfSecond());

    Config::set('haztakki-auth.throttle.limiters.sign_in_account.max_attempts', 1);

    Config::set('haztakki-auth.throttle.limiters.sign_in_account.decay_in_seconds', $seconds);

    $user = User::factory()->create();

    $signInService = App::make(SignInService::class);

    attemptTimes(1, fn (): SignInResult => $signInService->attemptPassword($user->email, 'wrong', false, Illuminate\Http\Request::create('/', 'POST', server: ['REMOTE_ADDR' => '10.0.0.1'])));

    expect(fn (): SignInResult => $signInService->attemptPassword($user->email, 'password', false, Illuminate\Http\Request::create('/', 'POST', server: ['REMOTE_ADDR' => '10.0.0.2'])))
        ->toThrow(ValidationException::class, "Too many attempts. Please try again in {$wait}, or reset your password.");
})
    ->with([
        'one' => [1, '1 second'],
        'several' => [30, '30 seconds'],
    ]);

it('tells an application how long to wait when it signs in too often', function (): void {
    Config::set('haztakki-auth.tokens.dpop', 'off');

    Date::setTestNow(Date::now()->startOfSecond());

    Route::post('/api/sign-in', fn (Illuminate\Http\Request $request): array => App::make(SignInService::class)
        ->forClient(new Client('Notes for Android', 'android', '1.0', 'Pixel 9'))
        ->attemptPassword($request->string('email')->toString(), $request->string('password')->toString(), null, $request)
        ->toArray());

    $user = User::factory()
        ->create();

    foreach (range(1, 5) as $ignored) {
        $this->postJson('https://example.test/api/sign-in', ['email' => $user->email, 'password' => 'wrong'])
            ->assertStatus(422);
    }

    Date::setTestNow(Date::now()->addSeconds(59));

    $this->postJson('https://example.test/api/sign-in', ['email' => $user->email, 'password' => 'password'])
        ->assertStatus(429)
        ->assertHeader('Retry-After', '1')
        ->assertJson([
            'message' => 'Too many attempts. Please try again in 1 second.',
            'code' => 'too_many_attempts',
            'errors' => ['email' => ['Too many attempts. Please try again in 1 second.']],
        ]);
});

it('shows a form the wait like any other error', function (): void {
    Date::setTestNow(Date::now()->startOfSecond());

    Route::post('/sign-in', function (Illuminate\Http\Request $request): string {
        App::make(SignInService::class)->attemptPassword($request->string('email')->toString(), $request->string('password')->toString(), false, $request);

        return 'signed in';
    })->middleware('web');

    $user = User::factory()
        ->create();

    foreach (range(1, 5) as $ignored) {
        $this->post('/sign-in', ['email' => $user->email, 'password' => 'wrong']);
    }

    $this->from(URL::route('login'))
        ->post('/sign-in', ['email' => $user->email, 'password' => 'password'])
        ->assertRedirect(URL::route('login'))
        ->assertHeaderMissing('Retry-After')
        ->assertSessionHasErrors(['email' => 'Too many attempts. Please try again in 60 seconds.']);
});

it('tells an application how long to wait before asking for another code', function (): void {
    App::instance(SmsTransport::class, new FakeSmsTransport);

    Date::setTestNow(Date::now()->startOfSecond());

    Route::post('/api/sign-in/phone', function (Illuminate\Http\Request $request): array {
        App::make(OneTimeCodeService::class)->sendSmsSignInCode($request->string('phone')->toString());

        return ['sent' => true];
    });

    $this->postJson('/api/sign-in/phone', ['phone' => '+358401234567'])
        ->assertOk();

    Date::setTestNow(Date::now()->addSeconds(20));

    $this->postJson('/api/sign-in/phone', ['phone' => '+358401234567'])
        ->assertStatus(429)
        ->assertHeader('Retry-After', '40')
        ->assertJson([
            'code' => 'code_recently_sent',
            'errors' => ['phone' => ['Please wait 40 seconds before asking for another code.']],
        ]);
});

it('answers in JSON wherever the application renders its errors as JSON', function (): void {
    App::make(ExceptionHandler::class)
        ->shouldRenderJsonWhen(fn (Illuminate\Http\Request $request): bool => $request->is('api/*'));

    Route::post('/api/sign-in/phone', function (Illuminate\Http\Request $request): array {
        App::make(OneTimeCodeService::class)->sendSmsSignInCode($request->string('phone')->toString());

        return ['sent' => true];
    });

    App::instance(SmsTransport::class, new FakeSmsTransport);

    Date::setTestNow(Date::now()->startOfSecond());

    $this->post('/api/sign-in/phone', ['phone' => '+358401234567'])
        ->assertOk();

    $this->post('/api/sign-in/phone', ['phone' => '+358401234567'])
        ->assertStatus(429)
        ->assertHeader('Retry-After', '60')
        ->assertJson(['code' => 'code_recently_sent']);
});

it('is a 429 however it is made', function (): void {
    $exception = TooManyAttemptsException::withMessages(['email' => 'Slow down.']);

    expect($exception->status)
        ->toBe(429)
        ->and($exception->retryAfter)
        ->toBe(1)
        ->and(CodeRecentlySentException::withMessages(['phone' => 'Wait.'])->status)
        ->toBe(429);
});

it('gives Laravel\'s own 429 the same shape with the documented respond()', function (): void {
    Date::setTestNow(Date::now()->startOfSecond());

    App::make(ExceptionHandler::class)->respondUsing(function (Response $response, Throwable $exception, Illuminate\Http\Request $request): Response {
        if (! $response instanceof JsonResponse || $response->getStatusCode() !== 429) {
            return $response;
        }

        return new JsonResponse([
            'message' => $exception->getMessage(),
            'code' => $exception instanceof TooManyAttemptsException ? $exception->errorCode() : 'too_many_attempts',
        ], 429, ['Retry-After' => $response->headers->get('Retry-After')]);
    });

    Route::post('/api/passkeys/options', fn (): array => ['options' => []])->middleware('throttle:1,1');

    $this->postJson('/api/passkeys/options')->assertOk();

    $this->postJson('/api/passkeys/options')
        ->assertStatus(429)
        ->assertHeader('Retry-After', '60')
        ->assertJson(['code' => 'too_many_attempts']);
});
