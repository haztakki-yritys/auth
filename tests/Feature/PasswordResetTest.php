<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Models\Passkey;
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

it('signs in an account without two-factor after a reset', function (): void {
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

it('asks a two-factor account for its second factor before signing in after a reset', function (): void {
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

it('queues the reset email', function (): void {
    Notification::fake();

    $user = User::factory()
        ->create();

    App::make(PasswordService::class)->sendResetLink($user->email, Request::instance());

    Notification::assertSentTo($user, QueuedResetPassword::class, fn (QueuedResetPassword $notification): bool => $notification instanceof ShouldQueue);
});

it('answers a reset with an unknown address like a wrong token', function (): void {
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

it('changes nothing on a reset with a remember choice that isn\'t configured', function (): void {
    Notification::fake();

    $user = User::factory()
        ->create();

    expect(fn (): mixed => App::make(PasswordService::class)->reset(resetCredentials($user), 'fortnight', Request::instance()))->toThrow(ValidationException::class);

    expect(Hash::check('password', (string) $user->fresh()?->password))->toBeTrue();
});

it('lets the reset email be the application\'s own class', function (): void {
    Notification::fake();

    $class = (new class('') extends QueuedResetPassword {})::class;

    Config::set('haztakki-auth.notifications.reset_password', $class);

    $user = User::factory()
        ->create();

    App::make(PasswordService::class)->sendResetLink($user->email, Request::instance());

    Notification::assertSentTo($user, $class);
});

it('removes what was added to the account and verifies the address when resetting the password of an address nobody had verified', function (): void {
    Notification::fake();

    $user = User::factory()
        ->unverified()
        ->withPhone()
        ->withTwoFactor()
        ->create();

    Passkey::factory()
        ->for($user)
        ->create([
            'name' => 'Added before the owner signed up',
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

it('keeps the phone and two-factor when resetting the password of a verified address', function (): void {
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

it('builds the reset link from the application URL, whatever host the request came in on', function (): void {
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

it('uses the application URL for the reset link even after the request has already built other links', function (): void {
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

it('treats an application URL without a scheme as https, never as the request host', function (): void {
    Config::set('app.url', 'app.example.com');

    $user = User::factory()->create();

    $request = HttpRequest::create('http://evil.test/forgot-password');

    App::instance('request', $request);

    App::make('url')->setRequest($request);

    expect(App::make(AuthEmailService::class)->resetUrl($user, 'token'))->toStartWith('https://app.example.com/');
});

it('tells an administrator whether a reset link was sent', function (): void {
    Notification::fake();

    $service = App::make(PasswordService::class);

    $users = User::factory()->count(6)->create();

    $users->each(fn (User $user) => expect($service->sendResetLinkTo($user))->toBe(Password::RESET_LINK_SENT));

    expect($service->sendResetLinkTo($users->first()))->toBe(Password::RESET_THROTTLED);

    Notification::assertCount(6);
});
