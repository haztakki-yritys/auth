<?php

declare(strict_types=1);

use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use PragmaRX\Google2FA\Google2FA;

test('an authenticator code works only once', function () {
    $user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();
    $code = (new Google2FA)->getCurrentOtp('TESTSECRET234567');
    $twoFactorService = App::make(TwoFactorService::class);

    expect($twoFactorService->verify($user, $code))->toBeTrue()
        ->and($twoFactorService->verify($user, $code))->toBeFalse();
});

test('a recovery code works only once', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();
    $twoFactorService = App::make(TwoFactorService::class);

    expect($twoFactorService->verifyRecoveryCode($user, 'recovery-code-1'))->toBeTrue()
        ->and($twoFactorService->verifyRecoveryCode($user, 'recovery-code-1'))->toBeFalse()
        ->and($twoFactorService->recoveryCodes($user))->toBe([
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
