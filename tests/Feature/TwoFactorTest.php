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

it('accepts an authenticator code only once', function (): void {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    $code = currentOtp();

    $twoFactorService = App::make(TwoFactorService::class);

    expect($twoFactorService->verify($user, $code))
        ->toBeTrue()
        ->and($twoFactorService->verify($user, $code))
        ->toBeFalse();
});

it('accepts a recovery code only once', function (): void {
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

it('refuses a recovery code already used elsewhere on a stale copy of the user', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $staleCopy = User::query()->findOrFail($user->getKey());

    $twoFactorService = App::make(TwoFactorService::class);

    $twoFactorService->verifyRecoveryCode($user, 'recovery-code-1');

    expect($twoFactorService->verifyRecoveryCode($staleCopy, 'recovery-code-1'))->toBeFalse();
});

it('refuses to start again with force once two-factor is on', function (): void {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    App::make(TwoFactorService::class)->enable($user, force: true);
})
    ->throws(LogicException::class, 'already on');

it('never accepts a code from a secret that was never confirmed', function (): void {
    $user = User::factory()->create();

    $twoFactorService = App::make(TwoFactorService::class);

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    $twoFactorService->enable($user);

    expect($twoFactorService->verify($user, (new Google2FA)->getCurrentOtp((string) $twoFactorService->secret($user))))
        ->toBeFalse()
        ->and($twoFactorService->recoveryCodes($user))
        ->toBe([]);
});

it('logs a wrong code at the two-factor challenge', function (): void {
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

it('refuses to confirm two-factor that is already on', function (): void {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    App::make(TwoFactorService::class)->confirm($user, currentOtp());
})
    ->throws(LogicException::class, 'already on');

it('forgets a two-factor secret that was never confirmed when the password changes', function (): void {
    Notification::fake();

    $user = User::factory()
        ->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    $user->enableTwoFactor();

    App::make(PasswordService::class)->change($user->fresh(), 'a-new-password-123');

    expect($user->fresh()?->two_factor_secret)->toBeNull();
});

it('gives new recovery codes when two-factor is confirmed', function (): void {
    Notification::fake();

    $user = User::factory()
        ->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    $user->enableTwoFactor();

    expect($user->fresh()?->twoFactorRecoveryCodes())->toBe([]);

    $user->fresh()?->confirmTwoFactor($this->twoFactorCode($user->fresh()));

    expect($user->fresh()?->twoFactorRecoveryCodes())->toHaveCount(8);
});

it('needs a second factor, not just the password, to turn two-factor off', function (): void {
    Notification::fake();

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    expect(fn (): mixed => $user->disableTwoFactor())->toThrow(ValidationException::class);

    $this->confirmIdentity($user, ConfirmationMethod::TwoFactor);

    $user->disableTwoFactor();

    expect($user->fresh()?->hasTwoFactorEnabled())->toBeFalse();
});

it('never reuses a secret set up in another session', function (): void {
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

it('needs a recent identity confirmation to set up two-factor or make new recovery codes', function (): void {
    $user = User::factory()->create();

    expect(fn (): mixed => $user->enableTwoFactor())->toThrow(ValidationException::class, 'Confirm it’s you');

    $withTwoFactor = User::factory()
        ->withTwoFactor()
        ->create();

    expect(fn (): mixed => $withTwoFactor->regenerateTwoFactorRecoveryCodes())->toThrow(ValidationException::class, 'Confirm it’s you');
});

it('accepts a new secret\'s first code even right after the old secret\'s code was used', function (): void {
    Notification::fake();

    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    App::make(TwoFactorService::class)->verify($user, currentOtp());

    App::make(TwoFactorService::class)->forceDisable($user->fresh());

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    $user->fresh()?->enableTwoFactor();

    $user->fresh()?->confirmTwoFactor((new Google2FA)->getCurrentOtp((string) $user->fresh()?->twoFactorSecret()));

    expect($user->fresh()?->hasTwoFactorEnabled())->toBeTrue();
});

it('lets support staff turn someone\'s two-factor off', function (): void {
    Notification::fake();

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    App::make(TwoFactorService::class)->forceDisable($user);

    expect($user->fresh()?->hasTwoFactorEnabled())->toBeFalse();

    $this->assertSecurityLogged($user, 'two_factor_disabled');
});

it('refuses to regenerate recovery codes with two-factor off', function (): void {
    User::factory()
        ->create()
        ->regenerateTwoFactorRecoveryCodes();
})
    ->throws(LogicException::class, 'off');

it('says how many recovery codes are left when one is used', function (): void {
    Event::fake([TwoFactorRecoveryCodeUsed::class]);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    App::make(TwoFactorService::class)->verifyRecoveryCode($user, 'recovery-code-1');

    Event::assertDispatched(TwoFactorRecoveryCodeUsed::class);
});

it('never lets a password alone read the secret or recovery codes once two-factor is on, or make new codes', function (): void {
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
        ->and(fn (): mixed => $user->twoFactorRecoveryCodes())
        ->toThrow(ValidationException::class, 'Confirm it’s you with a code')
        ->and(fn (): mixed => $user->regenerateTwoFactorRecoveryCodes())
        ->toThrow(ValidationException::class, 'Confirm it’s you with a code');

    $this->confirmIdentity($user);

    expect($user->twoFactorSecret())
        ->toBeNull()
        ->and($user->twoFactorRecoveryCodes())
        ->toHaveCount(2);
});

it('counts confirming two-factor as confirming with a second factor, so the new recovery codes can be shown', function (): void {
    Notification::fake();

    $user = User::factory()->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    $user->enableTwoFactor();

    $user->confirmTwoFactor($this->twoFactorCode($user));

    expect($user->twoFactorRecoveryCodes())->toHaveCount(8);
});

it('checks a code through the user\'s verifyTwoFactorCode, and says no when two-factor is off', function (): void {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    expect($user->verifyTwoFactorCode(currentOtp()))
        ->toBeTrue()
        ->and(
            User::factory()
                ->create()
                ->verifyTwoFactorCode('123456'),
        )
        ->toBeFalse();
});

it('gives a wrong code when setting up two-factor the same message as anywhere else', function (): void {
    $user = User::factory()->create();

    $this->confirmIdentity($user, ConfirmationMethod::Password);

    $user->enableTwoFactor();

    expect(fn (): mixed => $user->confirmTwoFactor('000000'))->toThrow(ValidationException::class, 'That code is incorrect.');
});
