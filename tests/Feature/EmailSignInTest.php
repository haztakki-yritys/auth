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

beforeEach(function (): void {
    Notification::fake();
});

it('signs its owner in with an emailed code', function (): void {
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

it('sends no code to an address nobody has verified', function (): void {
    $user = User::factory()
        ->unverified()
        ->create();

    App::make(SignInService::class)->sendEmailCode($user->email);

    Notification::assertNothingSent();
});

it('sends nothing and says nothing when a code is asked for an unknown address', function (): void {
    App::make(SignInService::class)->sendEmailCode('nobody@example.com');

    Notification::assertNothingSent();
});

it('refuses a wrong code', function (): void {
    $user = User::factory()
        ->create();

    App::make(SignInService::class)->sendEmailCode($user->email);

    App::make(SignInService::class)->attemptEmailCode($user->email, '000000', false, Request::instance());
})
    ->throws(ValidationException::class);

it('accepts a code only once', function (): void {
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

it('still challenges a two-factor account', function (): void {
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $signInService = App::make(SignInService::class);

    $signInService->sendEmailCode($user->email);

    expect($signInService->attemptEmailCode($user->email, $this->emailedCode($user), false, Request::instance()))->toBe(SignInResult::TwoFactorRequired);
});

it('refuses a second code straight away', function (): void {
    $user = User::factory()
        ->create();

    App::make(SignInService::class)->sendEmailCode($user->email);

    App::make(SignInService::class)->sendEmailCode($user->email);
})
    ->throws(ValidationException::class);

it('lets signing in by email be switched off', function (): void {
    Config::set('haztakki-auth.features.email_sign_in', false);

    App::make(SignInService::class)->sendEmailCode('ada@example.com');
})
    ->throws(FeatureDisabledException::class);

it('encrypts security emails on the queue', function (): void {
    expect(new SignInCode(OneTimeCodePurpose::EmailSignIn, '123456'))->toBeInstanceOf(ShouldBeEncrypted::class);
});

it('keeps the wait for a second code when the address is spelt another way', function (): void {
    $user = User::factory()
        ->create(['email' => 'ada@example.com']);

    App::make(SignInService::class)->sendEmailCode('ada@example.com');

    App::make(SignInService::class)->sendEmailCode("ada@exa\u{0301}mple.com ");
})
    ->throws(ValidationException::class);

it('refuses a code once its address has left the account or stopped being verified', function (array $change): void {
    $user = User::factory()
        ->create(['email' => 'ada@example.com']);

    $signInService = App::make(SignInService::class);

    $signInService->sendEmailCode('ada@example.com');

    $code = $this->emailedCode($user);

    updateColumns($user, $change);

    $signInService->attemptEmailCode('ada@example.com', $code, false, Request::instance());
})
    ->with([
        'address changed' => [['email' => 'someone-else@example.com']],
        'no longer verified' => [['email_verified_at' => null]],
    ])
    ->throws(ValidationException::class);
