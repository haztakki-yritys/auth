<?php

declare(strict_types=1);

use Carbon\CarbonInterface;
use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\AuthServiceProvider;
use Haztakki\Auth\Contracts\Identifier;
use Haztakki\Auth\Contracts\RedirectAfterSignIn;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Identifiers\SqidIdentifier;
use Haztakki\Auth\Models\DeviceSession;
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
use Illuminate\Support\Str;
use Laravel\Passkeys\Passkeys;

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

    expect($message->view)
        ->toBe([
            'html' => 'custom.html',
            'text' => 'haztakki-auth::mail.notification-text',
        ])
        ->and($message->actionUrl)
        ->toBe(Config::string('app.url').'/account/security');
});

test('a user model that does not extend the package one is refused', function () {
    Config::set('haztakki-auth.models.user', stdClass::class);

    AuthConfig::userModel();
})
    ->throws(LogicException::class);

test('the app boots before its user model extends the package one', function () {
    Config::set('haztakki-auth.models.user', stdClass::class);

    (new AuthServiceProvider(App::getFacadeRoot()))->boot();

    expect(Passkeys::userModel())->not->toBe(stdClass::class);
});

test('users only get a uuid when the app identifies them by uuid', function () {
    expect(
        User::factory()
            ->create()
            ->getAttribute('uuid'),
    )->toBeNull();

    useIdentifier('uuid');

    expect(Str::isUuid(User::factory()->create()->uuid, 7))
        ->toBeTrue()
        ->and(Str::isUuid(DeviceSession::factory()->create()->uuid, 7))
        ->toBeTrue();
});

test('a model extended under another name still finds itself by sqid', function () {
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

test('the identifier can be the application\'s own class', function () {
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

test('a sqid is left out of a model\'s array unless the app adds it', function () {
    useIdentifier('sqid');

    $user = User::factory()
        ->create();

    expect($user->toArray())->not->toHaveKey('sqid');
});

test('the sqid identifier says what to install when the library is missing', function () {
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

    expect(App::make(SignInRedirectService::class)->home())->toBe('https://example.test/people/'.$user->identifier());
});

class PersonalHome implements RedirectAfterSignIn
{
    public function url(BaseUser $user): string
    {
        return 'https://example.test/people/'.$user->identifier();
    }
}

test('a user is found by the configured identifier and nothing else', function (string $identifier, string $other) {
    useIdentifier($identifier);

    $user = User::factory()
        ->create();

    expect(User::findByIdentifier($user->identifier())?->is($user))
        ->toBeTrue()
        ->and(User::findByIdentifier((string) $user->getAttribute($other)))
        ->toBeNull()
        ->and(User::findByIdentifier('nonsense'))
        ->toBeNull()
        ->and(User::findByIdentifier(['not', 'a', 'value']))
        ->toBeNull();
})
    ->with([
        'id' => ['id', 'uuid'],
        'uuid' => ['uuid', 'id'],
        'sqid' => ['sqid', 'uuid'],
    ]);

test('an identifier that does not implement the contract is refused', function () {
    Config::set('haztakki-auth.identifier', 'sqid');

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

test('a config published before a setting existed still gets its default', function () {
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

test('a remembered device stores its end in the app\'s time zone', function () {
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

test('a sqid uses the model\'s own prefix when it has one', function () {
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

test('the morph map names every one of the package\'s models but the user', function () {
    expect(Relation::morphMap())->toHaveKeys(['device_session', 'one_time_code', 'recognised_device', 'passkey', 'security_event']);
});

test('the identifier comes from the container, so it can be swapped', function () {
    $swapped = new EmailIdentifier;

    Config::set('haztakki-auth.identifier', EmailIdentifier::class);
    App::instance(EmailIdentifier::class, $swapped);

    expect(AuthConfig::identifier())->toBe($swapped);
});

test('only an intended URL on the app is followed after signing in', function (string $intended, bool $followed) {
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
