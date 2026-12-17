<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\OneTimeCodePurpose;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Exceptions\FeatureDisabledException;
use Haztakki\Auth\Notifications\SignInCode;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Validation\ValidationException;

beforeEach(function () {
    Notification::fake();
});

test('an emailed code signs its owner in', function () {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);
    $signInService->sendEmailCode(strtoupper($user->email));

    $result = $signInService->attemptEmailCode($user->email, $this->emailedCode($user), 'week', Request::instance());

    expect($result)
        ->toBe(SignInResult::SignedIn)
        ->and(Auth::id())
        ->toBe($user->getKey());
});

test('no code is sent to an address nobody has verified', function () {
    $user = User::factory()
        ->unverified()
        ->create();

    App::make(SignInService::class)->sendEmailCode($user->email);

    Notification::assertNothingSent();
});

test('asking for a code for an unknown address sends nothing and says nothing', function () {
    App::make(SignInService::class)->sendEmailCode('nobody@example.com');

    Notification::assertNothingSent();
});

test('a wrong code is refused', function () {
    $user = User::factory()
        ->create();

    App::make(SignInService::class)->sendEmailCode($user->email);
    App::make(SignInService::class)->attemptEmailCode($user->email, '000000', false, Request::instance());
})
    ->throws(ValidationException::class);

test('a code works only once', function () {
    $user = User::factory()
        ->create();

    $signInService = App::make(SignInService::class);
    $signInService->sendEmailCode($user->email);
    $code = $this->emailedCode($user);

    $signInService->attemptEmailCode($user->email, $code, false, Request::instance());
    $signInService->signOut();
    $signInService->attemptEmailCode($user->email, $code, false, Request::instance());
})
    ->throws(ValidationException::class);

test('a two-factor account is still challenged', function () {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $signInService = App::make(SignInService::class);
    $signInService->sendEmailCode($user->email);

    expect($signInService->attemptEmailCode($user->email, $this->emailedCode($user), false, Request::instance()))->toBe(SignInResult::TwoFactorRequired);
});

test('a second code can\'t be asked for straight away', function () {
    $user = User::factory()
        ->create();

    App::make(SignInService::class)->sendEmailCode($user->email);
    App::make(SignInService::class)->sendEmailCode($user->email);
})
    ->throws(ValidationException::class);

test('signing in by email can be switched off', function () {
    Config::set('haztakki-auth.features.email_sign_in', false);

    App::make(SignInService::class)->sendEmailCode('ada@example.com');
})
    ->throws(FeatureDisabledException::class);

test('security emails are encrypted on the queue', function () {
    expect(new SignInCode(OneTimeCodePurpose::EmailSignIn, '123456'))->toBeInstanceOf(ShouldBeEncrypted::class);
});

test('spelling the address another way doesn\'t get round the wait for a second code', function () {
    $user = User::factory()
        ->create(['email' => 'ada@example.com']);

    App::make(SignInService::class)->sendEmailCode('ada@example.com');

    App::make(SignInService::class)->sendEmailCode("ada@exa\u{0301}mple.com ");
})
    ->throws(ValidationException::class);

test('a code is refused once its address has left the account or stopped being verified', function (array $change) {
    $user = User::factory()
        ->create(['email' => 'ada@example.com']);

    $signInService = App::make(SignInService::class);
    $signInService->sendEmailCode('ada@example.com');
    $code = $this->emailedCode($user);

    $user->forceFill($change)->save();

    $signInService->attemptEmailCode('ada@example.com', $code, false, Request::instance());
})
    ->with([
        'address changed' => [['email' => 'someone-else@example.com']],
        'no longer verified' => [['email_verified_at' => null]],
    ])
    ->throws(ValidationException::class);
