<?php

declare(strict_types=1);

use Haztakki\Auth\Actions\StorePasskey;
use Haztakki\Auth\Models\User as AuthUser;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\PasskeyService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\RememberService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\SocialAccountService;
use Haztakki\Auth\Services\ThrottleService;
use Haztakki\Auth\Social\SocialIdentity;
use Haztakki\Auth\Testing\FakePasskey;
use Haztakki\Auth\Testing\FakeSocialProvider;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\Request;
use Illuminate\Validation\ValidationException;
use Laravel\Passkeys\Actions\StorePasskey as BaseStorePasskey;

// Each request here loaded the account before it was secured, and saves after.
beforeEach(function (): void {
    Notification::fake();

    $this->user = User::factory()->create();

    $this->loadedBefore = $this->user->fresh();
});

function secureMeanwhile(): void
{
    App::make(AccountSecurityService::class)->secureAccount(test()->user);
}

it('refuses a new password', function (): void {
    secureMeanwhile();

    expect(fn (): mixed => App::make(PasswordService::class)->change($this->loadedBefore, 'thiefs-password'))
        ->toThrow(ValidationException::class, 'Your account has just changed. Please try again.')
        ->and(Hash::check('thiefs-password', (string) $this->user->fresh()?->password))
        ->toBeFalse();
});

it('still lets the person change their password twice', function (): void {
    App::make(PasswordService::class)->change($this->user, 'first-password');

    App::make(PasswordService::class)->change($this->user, 'second-password');

    expect(Hash::check('second-password', (string) $this->user->fresh()?->password))->toBeTrue();
});

it('refuses a password reset whose link was already checked', function (): void {
    // Runs after the link is checked, and before the new password is saved.
    $passwordService = new class(App::make(AccountSecurityService::class), App::make(ThrottleService::class), App::make(SignInService::class), App::make(RememberService::class)) extends PasswordService
    {
        protected function completeReset(AuthUser $user, string $password): void
        {
            secureMeanwhile();

            parent::completeReset($user, $password);
        }
    };

    Event::fake([PasswordReset::class]);

    expect(fn (): mixed => $passwordService->reset([
        'email' => $this->user->email,
        'password' => 'thiefs-password',
        'password_confirmation' => 'thiefs-password',
        'token' => Password::createToken($this->user),
    ], false, Request::instance()))
        ->toThrow(ValidationException::class)
        ->and(Hash::check('thiefs-password', (string) $this->user->fresh()?->password))
        ->toBeFalse()
        ->and(Auth::check())
        ->toBeFalse();

    Event::assertNotDispatched(PasswordReset::class);
});

it('refuses a new passkey, from a browser or an application', function (): void {
    Config::set('passkeys.relying_party_id', 'example.test');

    Config::set('passkeys.allowed_origins', ['https://example.test']);

    $passkeyService = App::make(PasskeyService::class);

    $options = $passkeyService->registrationOptions($this->loadedBefore);

    secureMeanwhile();

    // Laravel's own route for browsers saves with the class the container gives it.
    expect(App::make(BaseStorePasskey::class))
        ->toBeInstanceOf(StorePasskey::class)
        ->and(fn (): mixed => $passkeyService->register($this->loadedBefore, $options->challenge, 'Pixel 9', (new FakePasskey)->register($options)))
        ->toThrow(ValidationException::class, 'Your account has just changed. Please try again.')
        ->and($this->user->passkeys()->exists())
        ->toBeFalse();
});

it('refuses a new provider', function (): void {
    Config::set('haztakki-auth.features.social_sign_in', true);

    FakeSocialProvider::register('acme', 'Acme');

    $this->confirmIdentity($this->loadedBefore);

    secureMeanwhile();

    expect(fn (): mixed => App::make(SocialAccountService::class)->link($this->loadedBefore, new SocialIdentity('acme', 'acme-1')))
        ->toThrow(ValidationException::class, 'Your account has just changed. Please try again.')
        ->and($this->user->socialAccounts()->exists())
        ->toBeFalse();
});
