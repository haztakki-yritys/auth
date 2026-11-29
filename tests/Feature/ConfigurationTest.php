<?php

declare(strict_types=1);

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Contracts\Home;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Models\User as BaseUser;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\SignInRedirectService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\URL;

test('a security email can be swapped for the application\'s own', function () {
    Notification::fake();

    Config::set('haztakki-auth.notifications.password_changed', CustomPasswordChanged::class);

    $user = User::factory()
        ->create();

    App::make(AccountSecurityService::class)->passwordChanged($user, null, SignOutReason::PasswordChanged);

    Notification::assertSentTo($user, CustomPasswordChanged::class);
});

test('security emails use the configured views and route names', function () {
    Config::set([
        'haztakki-auth.mail.views.html' => 'custom.html',
        'haztakki-auth.routes.password_request' => 'security.edit',
    ]);

    $message = (new UnbrandedMailMessage)->resetPasswordAction();

    expect($message->view)->toBe([
        'html' => 'custom.html',
        'text' => 'haztakki-auth::mail.notification-text',
    ])
        ->and($message->actionUrl)->toBe(URL::route('security.edit'));
});

test('a user model that does not extend the package one is refused', function () {
    Config::set('haztakki-auth.models.user', stdClass::class);

    AuthConfig::userModel();
})
    ->throws(LogicException::class);

test('a model extended under another name still finds itself by sqid', function () {
    Config::set('haztakki-auth.models.user', Account::class);

    $account = Account::query()
        ->create([
            'name' => 'Ada',
            'email' => 'ada@example.com',
            'password' => 'password',
        ]);

    expect(Account::keyFromSqid((string) $account->sqid))->toBe($account->getKey());
});

class CustomPasswordChanged extends PasswordChanged
{
    public function toMail(object $notifiable): MailMessage
    {
        return new MailMessage;
    }
}

class Account extends User
{
    protected $table = 'users';
}

test('people are sent home to the configured route', function () {
    Config::set('haztakki-auth.home', 'security.edit');

    $this->actingAs(User::factory()->create());

    expect(App::make(SignInRedirectService::class)->home())->toBe(URL::route('security.edit'));
});

test('a home class can send each person somewhere of their own', function () {
    Config::set('haztakki-auth.home', PersonalHome::class);

    $user = User::factory()
        ->create();

    $this->actingAs($user);

    expect(App::make(SignInRedirectService::class)->home())->toBe('https://example.test/people/' . $user->identifier());
});

class PersonalHome implements Home
{
    public function url(BaseUser $user): string
    {
        return 'https://example.test/people/' . $user->identifier();
    }
}

test('a user is found by the configured identifier and nothing else', function (string $identifier, string $other) {
    Config::set('haztakki-auth.identifier', $identifier);

    $user = User::factory()
        ->create();

    expect(User::findByIdentifier($user->identifier())?->is($user))->toBeTrue()
        ->and(User::findByIdentifier((string) $user->getAttribute($other)))->toBeNull()
        ->and(User::findByIdentifier('nonsense'))->toBeNull()
        ->and(User::findByIdentifier(['not', 'a', 'value']))->toBeNull();
})
    ->with([
        'id' => ['id', 'uuid'],
        'uuid' => ['uuid', 'id'],
        'sqid' => ['sqid', 'uuid'],
    ]);

test('an identifier other than id, uuid or sqid is refused', function () {
    Config::set('haztakki-auth.identifier', 'email');

    AuthConfig::identifier();
})
    ->throws(LogicException::class);

test('an application user model with its own hidden and casts keeps the package ones', function () {
    $user = (new HiddenNameAccount)->forceFill([
        'name' => 'Aino',
        'two_factor_secret' => 'secret',
        'two_factor_confirmed_at' => '2026-11-28 09:41:00',
        'password' => 'password',
    ]);

    expect($user->toArray())
        ->not->toHaveKeys(['name', 'two_factor_secret', 'password'])
        ->and($user->two_factor_confirmed_at)->toBeInstanceOf(CarbonInterface::class)
        ->and($user->pending_phone_removal)->toBeFalse();
});

#[Hidden(['name'])]
class HiddenNameAccount extends User
{
    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
        ];
    }
}
