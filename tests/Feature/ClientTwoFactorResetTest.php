<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\FirstFactor;
use Haztakki\Auth\Exceptions\DpopException;
use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Haztakki\Auth\Http\Controllers\CancelTwoFactorResetController;
use Haztakki\Auth\Http\Controllers\CompleteTwoFactorResetController;
use Haztakki\Auth\Notifications\TwoFactorResetReady;
use Haztakki\Auth\Notifications\TwoFactorResetRequested;
use Haztakki\Auth\Services\ClientSignInService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TwoFactorResetService;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Validation\ValidationException;

beforeEach(function (): void {
    Date::setTestNow(Date::now()->startOfSecond());

    Notification::fake();

    Config::set('haztakki-auth.features.two_factor_reset', true);

    Route::post('/two-factor/reset/{user}/cancel', CancelTwoFactorResetController::class)->name('two-factor.reset.cancel');

    Route::post('/two-factor/reset/{user}/complete', CompleteTwoFactorResetController::class)->name('two-factor.reset.complete');

    $this->key = new DpopKey;

    $this->client = new Client('Notes for Android', 'android', '1.0', 'Pixel 9', dpopJkt: $this->key->thumbprint());

    $this->user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    $this->challenge = resetSignIn()->attemptPassword($this->user->email, 'password', null, signInRequest())->challenge;
});

function resetSignIn(?Client $client = null): ClientSignInService
{
    return App::make(SignInService::class)->forClient($client ?? test()->client);
}

it('lets an application at the two-factor step ask to turn two-factor off', function (): void {
    $availableAt = App::make(TwoFactorResetService::class)->requestForClient($this->challenge, $this->client);

    $inThreeDays = Date::now()
        ->addHours(72)
        ->toDateTimeString();

    expect($availableAt->toDateTimeString())
        ->toBe($inThreeDays)
        ->and($this->user->refresh()->two_factor_reset_requested_at?->toDateTimeString())
        ->toBe(Date::now()->toDateTimeString());

    Notification::assertSentTo($this->user, TwoFactorResetRequested::class);
});

it('sends nothing more when asked again while a reset is waiting', function (): void {
    $twoFactorResetService = App::make(TwoFactorResetService::class);

    $first = $twoFactorResetService->requestForClient($this->challenge, $this->client);

    Date::setTestNow(Date::now()->addMinute());

    expect($twoFactorResetService->requestForClient($this->challenge, $this->client)->toDateTimeString())->toBe($first->toDateTimeString());

    Notification::assertSentToTimes($this->user, TwoFactorResetRequested::class, 1);
});

it('still finishes the sign-in with the challenge, which cancels the reset', function (): void {
    App::make(TwoFactorResetService::class)->requestForClient($this->challenge, $this->client);

    $signIn = resetSignIn()->completeTwoFactorChallenge($this->challenge, currentOtp(), signInRequest());

    expect($signIn->isSignedIn())
        ->toBeTrue()
        ->and($this->user->refresh()->two_factor_reset_requested_at)
        ->toBeNull();
});

it('sends the completion link to a new sign-in from the application after the wait', function (): void {
    App::make(TwoFactorResetService::class)->requestForClient($this->challenge, $this->client);

    Date::setTestNow(Date::now()->addHours(73));

    $challenge = resetSignIn()->attemptPassword($this->user->email, 'password', null, signInRequest())->challenge;

    App::make(TwoFactorResetService::class)->sendCompletionLinkForClient((string) $challenge, $this->client);

    Notification::assertSentTo($this->user, TwoFactorResetReady::class);
});

it('doesn\'t send the completion link to an application before the wait is over', function (): void {
    App::make(TwoFactorResetService::class)->requestForClient($this->challenge, $this->client);

    App::make(TwoFactorResetService::class)->sendCompletionLinkForClient($this->challenge, $this->client);
})
    ->throws(ValidationException::class, 'You can turn off two-factor authentication after');

it('lets only the application holding the key that started the sign-in ask', function (): void {
    $otherClient = new Client('Notes for Android', 'android', '1.0', 'Pixel 9', dpopJkt: (new DpopKey)->thumbprint());

    expect(App::make(TwoFactorResetService::class)->canRequestForClient($this->challenge, $otherClient))->toBeFalse();

    App::make(TwoFactorResetService::class)->requestForClient($this->challenge, $otherClient);
})
    ->throws(DpopException::class);

it('needs an application\'s challenge to be still waiting for its two-factor code', function (): void {
    expect(App::make(TwoFactorResetService::class)->canRequestForClient('hztc_unknown', $this->client))->toBeFalse();

    App::make(TwoFactorResetService::class)->requestForClient('hztc_unknown', $this->client);
})
    ->throws(ValidationException::class, 'This sign-in has expired. Please sign in again.');

it('needs an application to have signed in with the password to ask', function (): void {
    $challenge = (string) resetSignIn()->beginSignIn($this->user, null, signInRequest(), FirstFactor::EmailCode)->challenge;

    expect(App::make(TwoFactorResetService::class)->canRequestForClient($challenge, $this->client))->toBeFalse();

    App::make(TwoFactorResetService::class)->requestForClient($challenge, $this->client);
})
    ->throws(ValidationException::class, 'Sign in with your password to turn off two-factor authentication.');

it('says with canRequestForClient whether an application can ask', function (): void {
    expect(App::make(TwoFactorResetService::class)->canRequestForClient($this->challenge, $this->client))->toBeTrue();

    updateColumns($this->user, ['password_reset_at' => Date::now()]);

    expect(App::make(TwoFactorResetService::class)->canRequestForClient($this->challenge, $this->client))->toBeFalse();

    Config::set('haztakki-auth.features.two_factor_reset', false);

    updateColumns($this->user, ['password_reset_at' => null]);

    expect(App::make(TwoFactorResetService::class)->canRequestForClient($this->challenge, $this->client))->toBeFalse();
});

it('says no from canRequestForClient, rather than throwing, when applications can\'t sign in', function (): void {
    Config::set('haztakki-auth.features.device_sessions', false);

    expect(App::make(TwoFactorResetService::class)->canRequestForClient($this->challenge, $this->client))->toBeFalse();
});

it('doesn\'t let an application ask with two-factor reset switched off', function (): void {
    Config::set('haztakki-auth.features.two_factor_reset', false);

    App::make(TwoFactorResetService::class)->requestForClient($this->challenge, $this->client);
})
    ->throws(FeatureDisabledException::class);

it('says no from canRequestForClient after a sign-in with a texted code', function (): void {
    $user = User::factory()
        ->withPhone('+358401234568')
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    $sms = $this->fakeSms();

    resetSignIn()->sendPhoneCode('+358401234568');

    $challenge = (string) resetSignIn()->attemptPhoneCode('+358401234568', $sms->lastCode(), null, signInRequest())->challenge;

    expect($challenge)
        ->not->toBe('')
        ->and(App::make(TwoFactorResetService::class)->canRequestForClient($challenge, $this->client))
        ->toBeFalse();

    expect($user->refresh()->two_factor_reset_requested_at)->toBeNull();
});
