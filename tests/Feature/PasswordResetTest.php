<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Notifications\QueuedResetPassword;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Request;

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

    $result = App::make(PasswordService::class)->reset(resetCredentials($user), Request::instance());

    expect($result)->toBe(SignInResult::SignedIn)
        ->and(Auth::id())->toBe($user->getKey())
        ->and(Hash::check('new-password-123', (string) $user->fresh()?->password))->toBeTrue();
});

test('a reset asks a two-factor account for its second factor before signing in', function () {
    Notification::fake();
    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $result = App::make(PasswordService::class)->reset(resetCredentials($user), Request::instance());

    expect($result)->toBe(SignInResult::TwoFactorRequired)
        ->and(Auth::check())->toBeFalse()
        ->and(App::make(SignInService::class)->challengedUser()?->is($user))->toBeTrue()
        ->and(Hash::check('new-password-123', (string) $user->fresh()?->password))->toBeTrue();
});

test('the reset email is queued', function () {
    Notification::fake();
    $user = User::factory()
        ->create();

    App::make(PasswordService::class)->sendResetLink($user->email, Request::instance());

    Notification::assertSentTo($user, QueuedResetPassword::class, fn (QueuedResetPassword $notification): bool => $notification instanceof ShouldQueue);
});
