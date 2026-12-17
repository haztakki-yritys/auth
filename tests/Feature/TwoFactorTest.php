<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\ConfirmationMethod;
use Haztakki\Auth\Events\TwoFactorRecoveryCodeUsed;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Session;
use Illuminate\Validation\ValidationException;
use PragmaRX\Google2FA\Google2FA;

test('an authenticator code works only once', function () {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    $code = (new Google2FA)->getCurrentOtp('TESTSECRET234567');
    $twoFactorService = App::make(TwoFactorService::class);

    expect($twoFactorService->verify($user, $code))
        ->toBeTrue()
        ->and($twoFactorService->verify($user, $code))
        ->toBeFalse();
});

test('a recovery code works only once', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $twoFactorService = App::make(TwoFactorService::class);

    $this->confirmIdentity($user);

    expect($twoFactorService->verifyRecoveryCode($user, 'recovery-code-1'))
        ->toBeTrue()
        ->and($twoFactorService->verifyRecoveryCode($user, 'recovery-code-1'))
        ->toBeFalse()
        ->and($twoFactorService->recoveryCodes($user))
        ->toBe([
            'recovery-code-2',
        ]);
});

test('a recovery code already used elsewhere is refused on a stale copy of the user', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $staleCopy = User::query()->findOrFail($user->getKey());
    $twoFactorService = App::make(TwoFactorService::class);

    $twoFactorService->verifyRecoveryCode($user, 'recovery-code-1');

    expect($twoFactorService->verifyRecoveryCode($staleCopy, 'recovery-code-1'))->toBeFalse();
});

test('starting again with force is refused once two-factor is on', function () {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    App::make(TwoFactorService::class)->enable($user, force: true);
})
    ->throws(LogicException::class, 'already on');

test('a code from a secret that was never confirmed is not accepted', function () {
    $user = User::factory()->create();
    $twoFactorService = App::make(TwoFactorService::class);

    $this->confirmIdentity($user, ConfirmationMethod::Password);
    $twoFactorService->enable($user);

    expect($twoFactorService->verify($user, (new Google2FA)->getCurrentOtp((string) $twoFactorService->secret($user))))
        ->toBeFalse()
        ->and($twoFactorService->recoveryCodes($user))
        ->toBe([]);
});

test('a wrong code at the two-factor challenge is logged', function () {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    Config::set('haztakki-auth.sign_in.timebox_in_microseconds', 0);
    App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::create('/'));

    try {
        App::make(SignInService::class)->completeTwoFactorChallenge('000000', Request::create('/'));
    } catch (ValidationException) {
    }

    $this->assertSecurityLogged($user, 'two_factor_challenge_failed');
});

test('confirming two-factor that is already on is refused', function () {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    App::make(TwoFactorService::class)->confirm($user, (new Google2FA)->getCurrentOtp('TESTSECRET234567'));
})
    ->throws(LogicException::class, 'already on');

test('a password change forgets a two-factor secret that was never confirmed', function () {
    Notification::fake();

    $user = User::factory()
        ->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);
    $user->enableTwoFactor();
    App::make(PasswordService::class)->change($user->fresh(), 'a-new-password-123');

    expect($user->fresh()?->two_factor_secret)->toBeNull();
});

test('confirming two-factor gives new recovery codes', function () {
    Notification::fake();

    $user = User::factory()
        ->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);
    $user->enableTwoFactor();

    expect($user->fresh()?->twoFactorRecoveryCodes())->toBe([]);

    $user->fresh()?->confirmTwoFactor($this->twoFactorCode($user->fresh()));

    expect($user->fresh()?->twoFactorRecoveryCodes())->toHaveCount(8);
});

test('turning two-factor off needs a second factor, not just the password', function () {
    Notification::fake();

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    expect(fn () => $user->disableTwoFactor())->toThrow(ValidationException::class);

    $this->confirmIdentity($user, ConfirmationMethod::TwoFactor);
    $user->disableTwoFactor();

    expect($user->fresh()?->hasTwoFactorEnabled())->toBeFalse();
});

test('a secret set up in another session isn\'t reused', function () {
    $user = User::factory()
        ->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);
    $user->enableTwoFactor();
    $planted = $user->fresh()?->twoFactorSecret();

    $user->fresh()?->enableTwoFactor();

    expect($user->fresh()?->twoFactorSecret())->toBe($planted);

    Session::flush();

    expect($user->fresh()?->twoFactorSecret())
        ->toBeNull()
        ->and($user->fresh()?->twoFactorQrCodeUrl())
        ->toBe('');

    $this->confirmIdentity($user, ConfirmationMethod::Password);
    $user->fresh()?->enableTwoFactor();

    expect($user->fresh()?->twoFactorSecret())->not->toBe($planted);
});

test('setting up two-factor or making new recovery codes needs a recent identity confirmation', function () {
    $user = User::factory()->create();

    expect(fn () => $user->enableTwoFactor())->toThrow(ValidationException::class, 'Confirm it\'s you');

    $withTwoFactor = User::factory()
        ->withTwoFactor()
        ->create();

    expect(fn () => $withTwoFactor->regenerateTwoFactorRecoveryCodes())->toThrow(ValidationException::class, 'Confirm it\'s you');
});

test('a new secret\'s first code works even right after the old secret\'s code was used', function () {
    Notification::fake();

    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    App::make(TwoFactorService::class)->verify($user, (new Google2FA)->getCurrentOtp('TESTSECRET234567'));
    App::make(TwoFactorService::class)->forceDisable($user->fresh());

    $this->confirmIdentity($user, ConfirmationMethod::Password);
    $user->fresh()?->enableTwoFactor();
    $user->fresh()?->confirmTwoFactor((new Google2FA)->getCurrentOtp((string) $user->fresh()?->twoFactorSecret()));

    expect($user->fresh()?->hasTwoFactorEnabled())->toBeTrue();
});

test('support staff can turn someone\'s two-factor off', function () {
    Notification::fake();

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    App::make(TwoFactorService::class)->forceDisable($user);

    expect($user->fresh()?->hasTwoFactorEnabled())->toBeFalse();
    $this->assertSecurityLogged($user, 'two_factor_disabled');
});

test('recovery codes can\'t be regenerated with two-factor off', function () {
    User::factory()
        ->create()
        ->regenerateTwoFactorRecoveryCodes();
})
    ->throws(LogicException::class, 'off');

test('using a recovery code says how many are left', function () {
    Event::fake([TwoFactorRecoveryCodeUsed::class]);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    App::make(TwoFactorService::class)->verifyRecoveryCode($user, 'recovery-code-1');

    Event::assertDispatched(TwoFactorRecoveryCodeUsed::class);
});

test('a password alone can\'t read the secret or recovery codes once two-factor is on, or make new codes', function () {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    expect($user->twoFactorSecret())
        ->toBeNull()
        ->and($user->twoFactorQrCodeUrl())
        ->toBe('')
        ->and($user->twoFactorQrCodeSvg())
        ->toBe('')
        ->and(fn () => $user->twoFactorRecoveryCodes())
        ->toThrow(ValidationException::class, 'Confirm it\'s you with a code')
        ->and(fn () => $user->regenerateTwoFactorRecoveryCodes())
        ->toThrow(ValidationException::class, 'Confirm it\'s you with a code');

    $this->confirmIdentity($user);

    expect($user->twoFactorSecret())
        ->toBeNull()
        ->and($user->twoFactorRecoveryCodes())
        ->toHaveCount(2);
});

test('confirming two-factor counts as confirming with a second factor, so the new recovery codes can be shown', function () {
    Notification::fake();
    $user = User::factory()->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);
    $user->enableTwoFactor();
    $user->confirmTwoFactor($this->twoFactorCode($user));

    expect($user->twoFactorRecoveryCodes())->toHaveCount(8);
});

test('the user\'s verifyTwoFactorCode checks a code, and says no when two-factor is off', function () {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    expect($user->verifyTwoFactorCode((new Google2FA)->getCurrentOtp('TESTSECRET234567')))
        ->toBeTrue()
        ->and(
            User::factory()
                ->create()
                ->verifyTwoFactorCode('123456'),
        )
        ->toBeFalse();
});

test('a wrong code when setting up two-factor gets the same message as anywhere else', function () {
    $user = User::factory()->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);
    $user->enableTwoFactor();

    expect(fn () => $user->confirmTwoFactor('000000'))->toThrow(ValidationException::class, 'That code is incorrect.');
});
