<?php

declare(strict_types=1);

use Carbon\CarbonInterface;
use Haztakki\Auth\Enums\FirstFactor;
use Haztakki\Auth\Events\TwoFactorResetCancelled;
use Haztakki\Auth\Http\Controllers\CancelTwoFactorResetController;
use Haztakki\Auth\Http\Controllers\CompleteTwoFactorResetController;
use Haztakki\Auth\Notifications\TwoFactorResetReady;
use Haztakki\Auth\Notifications\TwoFactorResetRequested;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\TwoFactorResetService;
use Haztakki\Auth\Services\TwoFactorService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Validation\ValidationException;
use PragmaRX\Google2FA\Google2FA;

beforeEach(function () {
    Date::setTestNow(Date::now()->startOfSecond());

    Notification::fake();
    Config::set('haztakki-auth.features.two_factor_reset', true);

    Route::post('/two-factor/reset/{user}/cancel', CancelTwoFactorResetController::class)->name('two-factor.reset.cancel');
    Route::post('/two-factor/reset/{user}/complete', CompleteTwoFactorResetController::class)->name('two-factor.reset.complete');

    $this->user = User::factory()
        ->withTwoFactor('TESTSECRET234567')
        ->create();

    App::make(SignInService::class)->attemptPassword($this->user->email, 'password', false, Request::instance());
});

it('turns two-factor off from an emailed link after the wait', function () {
    $twoFactorResetService = App::make(TwoFactorResetService::class);

    $availableAt = $twoFactorResetService->request();

    expect($availableAt->toDateTimeString())->toBe(
        Date::now()
            ->addHours(72)
            ->toDateTimeString(),
    );

    Notification::assertSentTo($this->user, TwoFactorResetRequested::class);

    Date::setTestNow(Date::now()->addHours(73));
    App::make(SignInService::class)->attemptPassword($this->user->email, 'password', false, Request::instance());

    $twoFactorResetService->sendCompletionLink();

    $url = null;

    Notification::assertSentTo($this->user, TwoFactorResetReady::class, function (TwoFactorResetReady $notification) use (&$url): bool {
        $url = $notification->completeUrl;

        return $notification->lapsesAt->equalTo(Date::now()->addHours(23));
    });

    expect($this->user->fresh()?->hasTwoFactorEnabled())->toBeTrue();

    $this->post($url)->assertRedirect('/login?two_factor_reset_completed=1');

    expect(Auth::check())
        ->toBeFalse()
        ->and($this->user->fresh()?->hasTwoFactorEnabled())
        ->toBeFalse()
        ->and($this->user->fresh()?->two_factor_reset_requested_at)
        ->toBeNull();

    $this->assertSecurityLogged($this->user, 'two_factor_reset_completed');
});

it('never finishes a reset with the password alone', function () {
    $twoFactorResetService = App::make(TwoFactorResetService::class);
    $twoFactorResetService->request();

    Date::setTestNow(Date::now()->addHours(73));
    App::make(SignInService::class)->attemptPassword($this->user->email, 'password', false, Request::instance());

    $twoFactorResetService->sendCompletionLink();

    expect($this->user->fresh()?->hasTwoFactorEnabled())->toBeTrue();
});

it('never sends the completion link before the wait is over', function () {
    App::make(TwoFactorResetService::class)->request();

    Date::setTestNow(Date::now()->addHours(71));
    App::make(SignInService::class)->attemptPassword($this->user->email, 'password', false, Request::instance());

    expect(fn () => App::make(TwoFactorResetService::class)->sendCompletionLink())->toThrow(ValidationException::class, 'after');

    Notification::assertNotSentTo($this->user, TwoFactorResetReady::class);
});

it('needs a pending request to send the completion link', function () {
    App::make(TwoFactorResetService::class)->sendCompletionLink();
})
    ->throws(ValidationException::class, 'Ask to turn off two-factor authentication first.');

it('ignores a completion link made before the wait is over', function () {
    App::make(TwoFactorResetService::class)->request();
    $url = App::make(TwoFactorResetService::class)->completeUrl($this->user->fresh());

    $this->post($url)->assertRedirect('/login?two_factor_reset_complete_failed=1');

    expect($this->user->fresh()?->hasTwoFactorEnabled())->toBeTrue();
});

it('stops a completion link working once the request is cancelled', function () {
    App::make(TwoFactorResetService::class)->request();

    Date::setTestNow(Date::now()->addHours(73));
    $url = App::make(TwoFactorResetService::class)->completeUrl($this->user->fresh());

    App::make(TwoFactorResetService::class)->cancel($this->user->fresh());

    $this->post($url)->assertRedirect('/login?two_factor_reset_complete_failed=1');

    expect($this->user->fresh()?->hasTwoFactorEnabled())->toBeTrue();
});

it('ignores a completion link from an older request', function () {
    App::make(TwoFactorResetService::class)->request();
    Date::setTestNow(Date::now()->addHours(73));
    $oldUrl = App::make(TwoFactorResetService::class)->completeUrl($this->user->fresh());

    App::make(TwoFactorResetService::class)->cancel($this->user->fresh());
    App::make(SignInService::class)->attemptPassword($this->user->email, 'password', false, Request::instance());
    App::make(TwoFactorResetService::class)->request();
    Date::setTestNow(Date::now()->addHours(73));

    $this->post($oldUrl)->assertForbidden();

    expect($this->user->fresh()?->hasTwoFactorEnabled())->toBeTrue();
});

it('refuses a tampered completion link', function () {
    App::make(TwoFactorResetService::class)->request();
    Date::setTestNow(Date::now()->addHours(73));
    $url = App::make(TwoFactorResetService::class)->completeUrl($this->user->fresh());

    $this->post($url.'x')->assertForbidden();

    expect($this->user->fresh()?->hasTwoFactorEnabled())->toBeTrue();
});

it('limits sending the completion link', function () {
    Config::set('haztakki-auth.throttle.limiters.two_factor_reset.max_attempts', 1);

    App::make(TwoFactorResetService::class)->request();
    Date::setTestNow(Date::now()->addHours(73));
    App::make(SignInService::class)->attemptPassword($this->user->email, 'password', false, Request::instance());

    App::make(TwoFactorResetService::class)->sendCompletionLink();

    expect(fn () => App::make(TwoFactorResetService::class)->sendCompletionLink())->toThrow(ValidationException::class, 'Too many attempts');
});

it('cancels a request when a two-factor code is used', function () {
    App::make(TwoFactorResetService::class)->request();

    App::make(SignInService::class)->completeTwoFactorChallenge((new Google2FA)->getCurrentOtp('TESTSECRET234567'), Request::instance());

    expect($this->user->fresh()?->two_factor_reset_requested_at)->toBeNull();
});

it('cancels a request from the link in the email', function () {
    App::make(TwoFactorResetService::class)->request();

    $url = App::make(TwoFactorResetService::class)->cancelUrl($this->user->fresh());

    $this->post($url)->assertRedirect();

    expect($this->user->fresh()?->two_factor_reset_requested_at)->toBeNull();
});

it('needs a sign-in waiting for its code to take a request', function () {
    App::make(SignInService::class)->clearChallenge();

    App::make(TwoFactorResetService::class)->request();
})
    ->throws(ValidationException::class, 'sign');

it('needs the password as the first factor for a reset', function () {
    App::make(SignInService::class)->clearChallenge();
    App::make(SignInService::class)->beginSignIn($this->user, false, Request::instance(), firstFactor: FirstFactor::EmailCode);

    App::make(TwoFactorResetService::class)->request();
})
    ->throws(ValidationException::class, 'Sign in with your password to turn off two-factor authentication.');

it('lets an unfinished request lapse after its window', function () {
    App::make(TwoFactorResetService::class)->request();

    Date::setTestNow(Date::now()->addHours(73));
    $url = App::make(TwoFactorResetService::class)->completeUrl($this->user->fresh());

    Date::setTestNow(Date::now()->addHours(24));
    App::make(SignInService::class)->attemptPassword($this->user->email, 'password', false, Request::instance());

    expect(fn () => App::make(TwoFactorResetService::class)->sendCompletionLink())->toThrow(ValidationException::class);

    $this->post($url)->assertForbidden();

    expect($this->user->fresh()?->hasTwoFactorEnabled())->toBeTrue();
});

it('cancels a pending request when two-factor is turned off', function () {
    App::make(TwoFactorResetService::class)->request();

    $this->confirmIdentity($this->user->fresh());
    $this->user->fresh()?->disableTwoFactor();

    expect($this->user->fresh()?->two_factor_reset_requested_at)->toBeNull();
});

it('cancels a pending request when the password changes', function () {
    App::make(TwoFactorResetService::class)->request();

    App::make(PasswordService::class)->change($this->user->fresh(), 'a-new-password-123');

    expect($this->user->fresh()?->two_factor_reset_requested_at)->toBeNull();
});

it('cancels nothing with a cancel link from an older request', function () {
    App::make(TwoFactorResetService::class)->request();
    $oldUrl = App::make(TwoFactorResetService::class)->cancelUrl($this->user->fresh());

    App::make(TwoFactorResetService::class)->cancel($this->user->fresh());

    Date::setTestNow(Date::now()->addMinute());
    App::make(TwoFactorResetService::class)->request();

    $this->post($oldUrl)->assertRedirect();

    expect($this->user->fresh()?->two_factor_reset_requested_at)->not->toBeNull();
});

it('stops the link working when the password is reset after the link was sent', function () {
    App::make(TwoFactorResetService::class)->request();
    Date::setTestNow(Date::now()->addHours(73));
    $url = App::make(TwoFactorResetService::class)->completeUrl($this->user->fresh());

    App::make(PasswordService::class)->reset([
        'email' => $this->user->email,
        'password' => 'a-new-password-123',
        'password_confirmation' => 'a-new-password-123',
        'token' => Password::createToken($this->user),
    ], false, Request::instance());

    $this->post($url)->assertRedirect('/login?two_factor_reset_complete_failed=1');

    expect($this->user->fresh()?->hasTwoFactorEnabled())->toBeTrue();
});

it('refuses the link while a password reset by email blocks two-factor reset', function () {
    App::make(TwoFactorResetService::class)->request();
    Date::setTestNow(Date::now()->addHours(73));
    $url = App::make(TwoFactorResetService::class)->completeUrl($this->user->fresh());

    $this->user->fresh()
        ?->forceFill(['password_reset_at' => Date::now()])
        ->save();

    $this->post($url)->assertRedirect('/login?two_factor_reset_complete_failed=1');

    expect($this->user->fresh()?->hasTwoFactorEnabled())->toBeTrue();
});

it('cancels a pending reset when a code is checked through verify', function () {
    App::make(TwoFactorResetService::class)->request();

    App::make(TwoFactorService::class)->verify($this->user->fresh(), (new Google2FA)->getCurrentOtp('TESTSECRET234567'));

    expect($this->user->fresh()?->two_factor_reset_requested_at)->toBeNull();
});

it('says whether there was a request to cancel when cancelling', function () {
    expect(App::make(TwoFactorResetService::class)->cancel($this->user->fresh()))->toBeFalse();
});

it('says so when a cancel link has nothing left to cancel', function () {
    App::make(TwoFactorResetService::class)->request();
    $url = App::make(TwoFactorResetService::class)->cancelUrl($this->user->fresh());

    $this->post($url)->assertRedirect('/forgot-password?two_factor_reset_cancelled=1');
    $this->post($url)->assertRedirect('/forgot-password?two_factor_reset_cancel_failed=1');
});

it('blocks a two-factor reset after a password reset by email until a second factor is used', function () {
    App::make(PasswordService::class)->reset([
        'email' => $this->user->email,
        'password' => 'a-new-password-123',
        'password_confirmation' => 'a-new-password-123',
        'token' => Password::createToken($this->user),
    ], false, Request::instance());

    App::make(SignInService::class)->attemptPassword($this->user->email, 'a-new-password-123', false, Request::instance());

    expect(fn () => App::make(TwoFactorResetService::class)->request())->toThrow(ValidationException::class, 'reset by email');

    Date::setTestNow(Date::now()->addDays(30));
    App::make(SignInService::class)->attemptPassword($this->user->email, 'a-new-password-123', false, Request::instance());

    expect(fn () => App::make(TwoFactorResetService::class)->request())->toThrow(ValidationException::class, 'reset by email');

    App::make(TwoFactorService::class)->verify($this->user->fresh(), (new Google2FA)->getCurrentOtp('TESTSECRET234567'));
    App::make(SignInService::class)->attemptPassword($this->user->email, 'a-new-password-123', false, Request::instance());

    expect(App::make(TwoFactorResetService::class)->request())->toBeInstanceOf(CarbonInterface::class);
});

it('keeps two-factor reset off by default', function () {
    expect(require dirname(__DIR__, 2).'/config/haztakki-auth.php')->features->two_factor_reset->toBeFalse();
});

it('says through canRequest whether a reset can be asked for', function () {
    expect(App::make(TwoFactorResetService::class)->canRequest())->toBeTrue();

    $this->user->forceFill(['password_reset_at' => Date::now()])->save();

    expect(App::make(TwoFactorResetService::class)->canRequest())->toBeFalse();
});

it('cancels a pending reset on a right two-factor code and says so, but not one that has lapsed', function () {
    Event::fake([TwoFactorResetCancelled::class]);

    App::make(TwoFactorResetService::class)->request();
    App::make(TwoFactorService::class)->verify($this->user->fresh(), (new Google2FA)->getCurrentOtp('TESTSECRET234567'));

    Event::assertDispatchedTimes(TwoFactorResetCancelled::class, 1);

    App::make(SignInService::class)->attemptPassword($this->user->email, 'password', false, Request::instance());
    App::make(TwoFactorResetService::class)->request();
    Date::setTestNow(Date::now()->addHours(72 + 25));
    App::make(TwoFactorService::class)->verify($this->user->fresh(), (new Google2FA)->getCurrentOtp('TESTSECRET234567'));

    Event::assertDispatchedTimes(TwoFactorResetCancelled::class, 1);
    expect($this->user->fresh()?->two_factor_reset_requested_at)->toBeNull();
});
