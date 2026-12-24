<?php

declare(strict_types=1);

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\AuthServiceProvider;
use Haztakki\Auth\Contracts\Identifier;
use Haztakki\Auth\Contracts\RedirectAfterSignIn;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Identifiers\SqidIdentifier;
use Haztakki\Auth\Models\User as BaseUser;
use Haztakki\Auth\Notifications\Messages\UnbrandedMailMessage;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\SignInRedirectService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Facades\URL;
use Laravel\Passkeys\Passkeys;

it('lets a security email be swapped for the application\'s own', function (): void {
    Notification::fake();

    Config::set('haztakki-auth.notifications.password_changed', CustomPasswordChanged::class);

    $user = User::factory()
        ->create();

    App::make(AccountSecurityService::class)->passwordChanged($user, null, SignOutReason::PasswordChanged);

    Notification::assertSentTo($user, CustomPasswordChanged::class);
});

it('uses the configured views and route names in security emails', function (): void {
    Config::set([
        'haztakki-auth.mail.views.html' => 'custom.html',
        'haztakki-auth.routes.password_request' => 'security.edit',
    ]);

    $message = (new UnbrandedMailMessage)->resetPasswordAction();

    expect($message->view)
        ->toBe([
            'html' => 'custom.html',
            'text' => 'haztakki-auth::mail.notification-text',
        ])
        ->and($message->actionUrl)
        ->toBe(Config::string('app.url').URL::route('security.edit', absolute: false));
});

it('refuses a user model that does not extend the package one', function (): void {
    Config::set('haztakki-auth.models.user', stdClass::class);

    AuthConfiguration::userModel();
})
    ->throws(LogicException::class);

it('lets the application boot before its user model extends the package one', function (): void {
    Config::set('haztakki-auth.models.user', stdClass::class);

    (new AuthServiceProvider(App::getFacadeRoot()))->boot();

    expect(Passkeys::userModel())->not->toBe(stdClass::class);
});

it('still finds a model extended under another name by sqid', function (): void {
    useIdentifier('sqid');

    Config::set('haztakki-auth.models.user', Account::class);

    $account = Account::query()
        ->create([
            'name' => 'Ada',
            'email' => 'ada@example.com',
            'password' => 'password',
        ]);

    expect(Account::findByIdentifier($account->identifier())?->is($account))->toBeTrue();
});

it('accepts the application\'s own class as the identifier', function (): void {
    Config::set('haztakki-auth.identifier', EmailIdentifier::class);

    $user = User::factory()
        ->create();

    expect($user->identifier())
        ->toBe($user->email)
        ->and(User::findByIdentifier($user->email)?->is($user))
        ->toBeTrue()
        ->and(User::findByIdentifier('nobody@example.com'))
        ->toBeNull();
});

it('leaves a sqid out of a model\'s array unless the application adds it', function (): void {
    useIdentifier('sqid');

    $user = User::factory()
        ->create();

    expect($user->toArray())->not->toHaveKey('sqid');
});

it('says what to install when the sqid identifier\'s library is missing', function (): void {
    new class extends SqidIdentifier
    {
        protected function libraryIsInstalled(): bool
        {
            return false;
        }
    };
})
    ->throws(LogicException::class, 'composer require red-explosion/laravel-sqids');

class EmailIdentifier implements Identifier
{
    public function name(): string
    {
        return 'email';
    }

    public function for(Model $model): string
    {
        return (string) $model->getAttribute('email');
    }

    public function scope(Builder $query, mixed $identifier): void
    {
        $query->where('email', is_string($identifier) ? $identifier : '');
    }

    public function assign(Model $model): void {}
}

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

it('sends people home to the configured route', function (): void {
    Config::set('haztakki-auth.home', 'security.edit');

    $this->actingAs(User::factory()->create());

    expect(App::make(SignInRedirectService::class)->home())->toBe(URL::route('security.edit'));
});

it('lets a home class send each person somewhere of their own', function (): void {
    Config::set('haztakki-auth.home', PersonalHome::class);

    $user = User::factory()
        ->create();

    $this->actingAs($user);

    expect(App::make(SignInRedirectService::class)->home())->toBe('https://example.test/people/'.$user->identifier());
});

class PersonalHome implements RedirectAfterSignIn
{
    public function url(BaseUser $user): string
    {
        return 'https://example.test/people/'.$user->identifier();
    }
}

it('finds a user by the configured identifier and nothing else', function (string $identifier, string $otherColumn): void {
    useIdentifier($identifier);

    $user = User::factory()
        ->create();

    expect(User::findByIdentifier($user->identifier())?->is($user))
        ->toBeTrue()
        ->and(User::findByIdentifier((string) $user->getAttribute($otherColumn)))
        ->toBeNull()
        ->and(User::findByIdentifier('nonsense'))
        ->toBeNull()
        ->and(User::findByIdentifier(['not', 'a', 'value']))
        ->toBeNull();
})
    ->with([
        'id' => ['id', 'ulid'],
        'uuid' => ['uuid', 'ulid'],
        'ulid' => ['ulid', 'uuid'],
        'sqid' => ['sqid', 'ulid'],
    ]);

it('refuses an identifier that does not implement the contract', function (): void {
    Config::set('haztakki-auth.identifier', 'sqid');

    AuthConfiguration::identifier();
})
    ->throws(LogicException::class);

it('keeps the package\'s hidden and casts on an application user model with its own', function (): void {
    $user = new HiddenNameAccount;

    $user->name = 'Aino';

    $user->two_factor_secret = 'secret';

    $user->two_factor_confirmed_at = '2026-11-28 09:41:00';

    $user->password = 'password';

    expect($user->toArray())
        ->not->toHaveKeys(['name', 'two_factor_secret', 'password'])
        ->and($user->two_factor_confirmed_at)
        ->toBeInstanceOf(CarbonInterface::class)
        ->and($user->pending_phone_removal)
        ->toBeFalse();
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

it('still gives a configuration published before a setting existed its default', function (): void {
    $provider = new class(App::getFacadeRoot()) extends AuthServiceProvider
    {
        public function merge(array $defaults, array $settings): array
        {
            return $this->mergeSettings($defaults, $settings);
        }
    };

    $merged = $provider->merge(
        ['two_factor' => ['issuer' => null, 'recovery_code_count' => 8], 'mail' => ['retry_delays_in_seconds' => [10, 60]], 'remember' => ['choices_in_minutes' => ['day' => 1440, 'forever' => null]]],
        ['two_factor' => ['issuer' => 'Acme'], 'mail' => ['retry_delays_in_seconds' => [5]], 'remember' => ['choices_in_minutes' => ['week' => 10080]]],
    );

    expect($merged)->toBe([
        'two_factor' => ['issuer' => 'Acme', 'recovery_code_count' => 8],
        'mail' => ['retry_delays_in_seconds' => [5]],
        'remember' => ['choices_in_minutes' => ['week' => 10080]],
    ]);
});

it('stores a remembered device\'s end in the application\'s time zone', function (): void {
    Config::set('app.timezone', 'Europe/Helsinki');

    date_default_timezone_set('Europe/Helsinki');

    try {
        $until = Date::now()
            ->addDay()
            ->getTimestamp();

        Session::put('haztakki-auth.remember', ['choice' => 'day', 'until' => $until]);

        $user = User::factory()->create();

        App::make(DeviceSessionService::class)->touch($user, Session::getId(), '127.0.0.1', null);

        expect(
            $user->deviceSessions()
                ->sole()
                ->remembered_until?->getTimestamp(),
        )->toBe($until);
    } finally {
        date_default_timezone_set('UTC');
    }
});

it('uses the model\'s own prefix for a sqid when it has one', function (): void {
    useIdentifier('sqid');

    Config::set('haztakki-auth.models.user', PrefixedAccount::class);

    $account = PrefixedAccount::query()
        ->create([
            'name' => 'Ada',
            'email' => 'ada@example.com',
            'password' => 'password',
        ]);

    expect($account->identifier())
        ->toStartWith('acct')
        ->and(PrefixedAccount::findByIdentifier($account->identifier())?->is($account))
        ->toBeTrue();
});

class PrefixedAccount extends User
{
    protected $table = 'users';

    public function getSqidPrefix(): string
    {
        return 'acct';
    }
}

it('names every one of the package\'s models but the user in the morph map', function (): void {
    expect(Relation::morphMap())->toHaveKeys(['device_session', 'one_time_code', 'recognised_device', 'passkey', 'security_event']);
});

it('takes the identifier from the container, so it can be swapped', function (): void {
    $swapped = new EmailIdentifier;

    Config::set('haztakki-auth.identifier', EmailIdentifier::class);

    App::instance(EmailIdentifier::class, $swapped);

    expect(AuthConfiguration::identifier())->toBe($swapped);
});

it('only follows an intended URL on the application after signing in', function (string $intended, bool $followed): void {
    $this->actingAs(User::factory()->create());

    Session::put('url.intended', $intended);

    $destination = App::make(SignInRedirectService::class)->destination();

    expect($destination === $intended)->toBe($followed);
})
    ->with([
        'a page on the app' => ['https://example.test/billing', true],
        'another host' => ['https://evil.test/billing', false],
        'a host that starts like the app' => ['https://example.test.evil.test/', false],
        'credentials before the host' => ['https://example.test@evil.test/', false],
        'user info on the app' => ['https://user:pass@example.test/', false],
        'a javascript URL' => ['javascript:alert(1)', false],
        'a scheme-relative URL' => ['//evil.test/billing', false],
        'a relative path' => ['/billing', false],
    ]);
