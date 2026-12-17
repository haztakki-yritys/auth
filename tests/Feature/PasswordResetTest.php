<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Notifications\QueuedResetPassword;
use Haztakki\Auth\Services\AuthEmailService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Http\Request as HttpRequest;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;

/**
 * @return array{email: string, password: string, password_confirmation: string, token: string}
 */
function resetCredentials(User $user): array
{
    return [
        'email' => $user->email,
        'password' => 'new-password-123',
        'password_confirmation' => 'new-password-123',
        'token' => Password::createToken($user),
    ];
}

test('a reset signs in an account without two-factor', function () {
    Notification::fake();

    $user = User::factory()
        ->create();

    $result = App::make(PasswordService::class)->reset(resetCredentials($user), false, Request::instance());

    expect($result)
        ->toBe(SignInResult::SignedIn)
        ->and(Auth::id())
        ->toBe($user->getKey())
        ->and(Hash::check('new-password-123', (string) $user->fresh()?->password))
        ->toBeTrue();
});

test('a reset asks a two-factor account for its second factor before signing in', function () {
    Notification::fake();

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $result = App::make(PasswordService::class)->reset(resetCredentials($user), false, Request::instance());

    expect($result)
        ->toBe(SignInResult::TwoFactorRequired)
        ->and(Auth::check())
        ->toBeFalse()
        ->and(
            App::make(SignInService::class)
                ->twoFactorChallengedUser()
                ?->is($user),
        )
        ->toBeTrue()
        ->and(Hash::check('new-password-123', (string) $user->fresh()?->password))
        ->toBeTrue();
});

test('the reset email is queued', function () {
    Notification::fake();

    $user = User::factory()
        ->create();

    App::make(PasswordService::class)->sendResetLink($user->email, Request::instance());

    Notification::assertSentTo($user, QueuedResetPassword::class, fn (QueuedResetPassword $notification): bool => $notification instanceof ShouldQueue);
});

test('resetting with an unknown address answers like a wrong token', function () {
    try {
        App::make(PasswordService::class)->reset([
            'email' => 'nobody@example.com',
            'password' => 'new-password-123',
            'password_confirmation' => 'new-password-123',
            'token' => 'bogus',
        ], false, HttpRequest::create('/'));
    } catch (ValidationException $exception) {
        expect($exception->errors()['email'][0])->toBe(Lang::get(Password::INVALID_TOKEN));

        return;
    }

    $this->fail('No exception was thrown.');
});

test('a reset with a remember choice that isn\'t configured changes nothing', function () {
    Notification::fake();

    $user = User::factory()
        ->create();

    expect(fn () => App::make(PasswordService::class)->reset(resetCredentials($user), 'fortnight', Request::instance()))->toThrow(ValidationException::class);

    expect(Hash::check('password', (string) $user->fresh()?->password))->toBeTrue();
});

test('the reset email can be the app\'s own class', function () {
    Notification::fake();
    $class = (new class('') extends QueuedResetPassword {})::class;
    Config::set('haztakki-auth.notifications.reset_password', $class);

    $user = User::factory()
        ->create();

    App::make(PasswordService::class)->sendResetLink($user->email, Request::instance());

    Notification::assertSentTo($user, $class);
});

test('resetting the password of an address nobody had verified removes what was added to the account, and verifies it', function () {
    Notification::fake();

    $user = User::factory()
        ->unverified()
        ->withPhone()
        ->withTwoFactor()
        ->create();

    DB::table('passkeys')->insert([
        'uuid' => (string) Str::uuid(),
        'user_id' => $user->getKey(),
        'name' => 'Added before the owner signed up',
        'credential_id' => 'credential',
        'credential' => '{}',
    ]);

    $result = App::make(PasswordService::class)->reset(resetCredentials($user), false, Request::instance());

    expect($result)
        ->toBe(SignInResult::SignedIn)
        ->and($user->fresh())
        ->phone->toBeNull()
        ->two_factor_secret->toBeNull()
        ->and($user->fresh()?->hasVerifiedEmail())
        ->toBeTrue()
        ->and(
            DB::table('passkeys')
                ->where('user_id', $user->getKey())
                ->exists(),
        )
        ->toBeFalse();
});

test('resetting the password of a verified address keeps the phone and two-factor', function () {
    Notification::fake();

    $user = User::factory()
        ->withPhone()
        ->withTwoFactor()
        ->create();

    App::make(PasswordService::class)->reset(resetCredentials($user), false, Request::instance());

    expect($user->fresh())
        ->phone->not->toBeNull()
        ->two_factor_secret->not->toBeNull();
});

test('the reset link is built from the app URL, whatever host the request came in on', function () {
    Config::set('app.url', 'https://app.example.com');
    $user = User::factory()->create();

    $request = HttpRequest::create('http://evil.test/forgot-password');
    App::instance('request', $request);
    App::make('url')->setRequest($request);

    expect(App::make(AuthEmailService::class)->resetUrl($user, 'token'))
        ->toStartWith('https://app.example.com/')
        ->and(App::make(AuthEmailService::class)->verificationUrl($user))
        ->toStartWith('https://app.example.com/');
});

test('the reset link uses the app URL even after the request has already built other links', function () {
    Config::set('app.url', 'https://app.example.com');
    $user = User::factory()->create();

    $request = HttpRequest::create('http://evil.test/forgot-password');
    App::instance('request', $request);
    App::make('url')->setRequest($request);
    App::make('url')->route('login');

    expect(App::make(AuthEmailService::class)->resetUrl($user, 'token'))
        ->toStartWith('https://app.example.com/')
        ->and(App::make('url')->route('login'))
        ->toStartWith('http://evil.test/');
});

test('an app URL without a scheme is treated as https, never as the request host', function () {
    Config::set('app.url', 'app.example.com');
    $user = User::factory()->create();

    $request = HttpRequest::create('http://evil.test/forgot-password');
    App::instance('request', $request);
    App::make('url')->setRequest($request);

    expect(App::make(AuthEmailService::class)->resetUrl($user, 'token'))->toStartWith('https://app.example.com/');
});
