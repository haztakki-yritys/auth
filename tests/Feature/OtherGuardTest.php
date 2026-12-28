<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Enums\SignInResult;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Http\Middleware\HandleRemoteSignOut;
use Haztakki\Auth\Http\Middleware\RequireSecondFactor;
use Haztakki\Auth\Http\Middleware\TrackDeviceSession;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Notifications\QueuedResetPassword;
use Haztakki\Auth\Services\AccountDeletionService;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\AuthEmailService;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\IdentityConfirmationService;
use Haztakki\Auth\Services\ImpersonationService;
use Haztakki\Auth\Services\PasskeyService;
use Haztakki\Auth\Services\PasswordService;
use Haztakki\Auth\Services\RememberService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\SignOutNoticeService;
use Haztakki\Auth\Support\ApplicationGuard;
use Haztakki\Auth\Testing\FakePasskey;
use Haztakki\Auth\Tests\Fixtures\Player;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Http\Response;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\EncryptedStore;
use Illuminate\Session\Store;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Facades\URL;
use Illuminate\Support\Str;

// As in a game whose default guard is for its players, while the package's users sign in on "web".
beforeEach(function (): void {
    Schema::create('players', function (Blueprint $table): void {
        $table->id();

        $table->string('name');

        $table->string('email')->unique();

        $table->string('password');

        $table->rememberToken();

        $table->timestamps();
    });

    Config::set([
        'auth.providers.players' => ['driver' => 'eloquent', 'model' => Player::class],
        'auth.guards.player' => ['driver' => 'session', 'provider' => 'players'],
        'auth.passwords.players' => ['provider' => 'players', 'table' => 'password_reset_tokens', 'expire' => 60, 'throttle' => 0],
        'auth.defaults.passwords' => 'players',
        'haztakki-auth.guard' => 'web',
        'haztakki-auth.password_broker' => 'users',
    ]);

    Auth::setDefaultDriver('player');

    $this->player = Player::query()->create(['name' => 'Pat', 'email' => 'pat@example.com', 'password' => Hash::make('password')]);
});

it('signs the person in with a password on the configured guard, leaving the default guard\'s players alone', function (): void {
    $user = User::factory()->create();

    $result = App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());

    expect($result)
        ->toBe(SignInResult::SignedIn)
        ->and(Auth::guard('web')->id())
        ->toBe($user->getKey())
        ->and(Auth::guard('player')->guest())
        ->toBeTrue()
        ->and(Auth::getDefaultDriver())
        ->toBe('player');

    $this->assertSecurityLogged($user, 'signed_in');
});

it('ends the configured guard\'s sign-in when signing out', function (): void {
    $user = User::factory()->create();

    App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());

    App::make(SignInService::class)->signOut();

    expect(Auth::guard('web')->guest())->toBeTrue();
});

it('keeps device sessions for the configured guard, and lets players pass through untouched', function (): void {
    Route::middleware(['web', TrackDeviceSession::class, RequireSecondFactor::class])->get('/play', fn (): string => 'play');

    Auth::guard('player')->setUser($this->player);

    $this->get('/play')
        ->assertOk()
        ->assertSee('play');

    expect(Auth::getDefaultDriver())->toBe('player');

    $this->assertDatabaseCount('device_sessions', 0);

    $user = User::factory()->create();

    Auth::guard('web')->setUser($user);

    $this->get('/play')->assertRedirect(AuthConfig::route('password_confirm'));

    $this->assertDatabaseCount('device_sessions', 1);
});

it('checks a password being confirmed against the configured guard\'s users', function (): void {
    $user = User::factory()->create();

    Auth::guard('web')->setUser($user);

    App::make(IdentityConfirmationService::class)->confirmPassword($user, 'password');

    expect(App::make(IdentityConfirmationService::class)->isConfirmed($user))->toBeTrue();
});

it('takes the user model from the configured guard\'s provider', function (): void {
    Config::set([
        'auth.providers.admins' => ['driver' => 'eloquent', 'model' => User::class],
        'auth.providers.users.model' => Player::class,
        'auth.guards.web.provider' => 'admins',
    ]);

    expect(AuthConfig::userModel())->toBe(User::class);
});

it('sends password reset links from the configured broker', function (): void {
    Notification::fake();

    $user = User::factory()->create();

    App::make(PasswordService::class)->sendResetLink($user->email, Request::instance());

    Notification::assertSentTo($user, QueuedResetPassword::class);
});

it('gives the configured broker\'s expiry in the reset email, not the default broker\'s', function (): void {
    Config::set('auth.passwords.users.expire', 120);

    $user = User::factory()->create();

    $message = App::make(AuthEmailService::class)->resetPasswordMessage($user, 'token');

    expect($message->outroLines)->toContain('This link expires in 2 hours.');
});

it('puts laravel/passkeys\' routes on the configured guard, though they load before Auth boots', function (): void {
    $this->bootWith([
        'auth.guards.admin' => ['driver' => 'session', 'provider' => 'users'],
        'haztakki-auth.guard' => 'admin',
    ]);

    expect(Config::get('passkeys.guard'))
        ->toBe('admin')
        ->and(Route::getRoutes()
            ->getByName('passkey.login')
            ?->gatherMiddleware())
        ->toContain('guest:admin')
        ->and(Route::getRoutes()
            ->getByName('passkey.store')
            ?->gatherMiddleware())
        ->toContain('auth:admin');
});

it('sends reset links from a broker for the guard\'s provider when no broker is configured', function (): void {
    Notification::fake();

    Config::set('haztakki-auth.password_broker', null);

    $user = User::factory()->create();

    App::make(PasswordService::class)->sendResetLink($user->email, Request::instance());

    expect(AuthConfig::passwordBroker())->toBe('users');

    Notification::assertSentTo($user, QueuedResetPassword::class);
});

it('says so when asked for a reset link with no broker for the guard\'s provider', function (): void {
    Config::set([
        'haztakki-auth.password_broker' => null,
        'auth.passwords' => ['players' => Config::get('auth.passwords.players')],
    ]);

    expect(fn (): mixed => AuthConfig::passwordBroker())->toThrow(LogicException::class, 'No password broker in config/auth.php uses the [users] provider of the [web] guard.');
});

it('still takes the user model from the users provider when no guard is configured', function (): void {
    Config::set([
        'haztakki-auth.guard' => null,
        'haztakki-auth.password_broker' => null,
    ]);

    expect(AuthConfig::userModel())
        ->toBe(User::class)
        ->and(AuthConfig::passwordBroker())
        ->toBeNull();
});

it('uses the default guard when none is configured', function (): void {
    Config::set('haztakki-auth.guard', null);

    Auth::setDefaultDriver('web');

    $user = User::factory()->create();

    App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());

    expect(Auth::id())
        ->toBe($user->getKey())
        ->and(AuthConfig::guard())
        ->toBe('web');
});

it('checks the guard a route\'s auth middleware chooses when no guard is configured', function (): void {
    Config::set('haztakki-auth.guard', null);

    Config::set('auth.guards.admin', ['driver' => 'session', 'provider' => 'users']);

    Auth::setDefaultDriver('web');

    Route::middleware(['web', 'auth:admin', TrackDeviceSession::class, RequireSecondFactor::class])->get('/admin', fn (): string => 'admin');

    $this->actingAs(User::factory()->create(), 'admin');

    $this->get('/admin')->assertRedirect(AuthConfig::route('password_confirm'));

    $this->assertDatabaseCount('device_sessions', 1);
});

it('makes laravel/passkeys sign in on the application\'s default guard when no guard is configured', function (): void {
    $this->bootWith([
        'auth.guards.admin' => ['driver' => 'session', 'provider' => 'users'],
        'auth.defaults.guard' => 'admin',
        'haztakki-auth.guard' => null,
    ]);

    expect(Config::get('passkeys.guard'))
        ->toBe('admin')
        ->and(Route::getRoutes()
            ->getByName('passkey.login')
            ?->gatherMiddleware())
        ->toContain('guest:admin');
});

it('leaves alone a passkeys guard the application chose', function (): void {
    $this->bootWith([
        'auth.guards.admin' => ['driver' => 'session', 'provider' => 'users'],
        'passkeys.guard' => 'admin',
        'haztakki-auth.guard' => null,
    ]);

    expect(Config::get('passkeys.guard'))->toBe('admin');
});

// As the game boots. Its default guard is "player", and it names no default password broker.
function bootAsTheGame(): void
{
    Config::set([
        'auth.defaults.guard' => 'player',
        'auth.defaults.passwords' => null,
        'haztakki-auth.password_broker' => null,
    ]);

    App::instance(ApplicationGuard::class, new ApplicationGuard('player'));
}

function playerSessionKey(): string
{
    $guard = Auth::guard('player');

    return $guard instanceof SessionGuard ? $guard->getName() : '';
}

it('signs the person in on the configured guard with an emailed code, leaving the player signed in', function (): void {
    bootAsTheGame();

    Notification::fake();

    Auth::guard('player')->login($this->player);

    $user = User::factory()->create();

    $signInService = App::make(SignInService::class);

    $signInService->sendEmailCode($user->email);

    $result = $signInService->attemptEmailCode($user->email, $this->emailedCode($user), false, Request::instance());

    expect($result)
        ->toBe(SignInResult::SignedIn)
        ->and(Auth::guard('web')->id())
        ->toBe($user->getKey())
        ->and(Session::get(playerSessionKey()))
        ->toBe($this->player->getKey());
});

it('signs the person in on the configured guard after the two-factor challenge, leaving the player signed in', function (): void {
    bootAsTheGame();

    Auth::guard('player')->login($this->player);

    $user = User::factory()
        ->withTwoFactor()
        ->create();

    $signInService = App::make(SignInService::class);

    expect($signInService->attemptPassword($user->email, 'password', false, Request::instance()))
        ->toBe(SignInResult::TwoFactorRequired)
        ->and(Auth::guard('web')->guest())
        ->toBeTrue();

    $signInService->completeTwoFactorChallenge($this->twoFactorCode($user), Request::instance());

    expect(Auth::guard('web')->id())
        ->toBe($user->getKey())
        ->and(Session::get(playerSessionKey()))
        ->toBe($this->player->getKey());
});

it('signs the person in on the configured guard with a passkey, leaving the player signed in', function (): void {
    bootAsTheGame();

    Config::set('passkeys.relying_party_id', 'example.test');

    Config::set('passkeys.allowed_origins', ['https://example.test']);

    $user = User::factory()->create();

    $passkey = new FakePasskey;

    $passkeyService = App::make(PasskeyService::class);

    $registration = $passkeyService->registrationOptions($user);

    $passkeyService->register($user, $registration->challenge, 'Laptop', $passkey->register($registration));

    Auth::guard('player')->login($this->player);

    $options = $this->getJson('https://example.test/passkeys/login/options')
        ->assertOk()
        ->json('options');

    $this->postJson('https://example.test/passkeys/login', ['credential' => $passkey->use($options)])
        ->assertSuccessful();

    expect(Auth::guard('web')->id())
        ->toBe($user->getKey())
        ->and(Session::get(playerSessionKey()))
        ->toBe($this->player->getKey());
});

it('leaves the player signed in, under a new session ID, when the person signs out', function (string $how): void {
    bootAsTheGame();

    Auth::guard('player')->login($this->player);

    $user = User::factory()->create();

    $signInService = App::make(SignInService::class);

    $signInService->attemptPassword($user->email, 'password', false, Request::instance());

    $sessionId = Session::getId();

    $token = Session::token();

    match ($how) {
        'everywhere here' => $signInService->signOut(),
        'this device' => $signInService->signOutThisDevice(),
    };

    expect(Session::get(playerSessionKey()))
        ->toBe($this->player->getKey())
        ->and(Auth::guard('web')->guest())
        ->toBeTrue()
        ->and(Session::has('haztakki-auth'))
        ->toBeFalse()
        ->and(Session::getId())
        ->not->toBe($sessionId)
        ->and(Session::token())
        ->not->toBe($token);
})
    ->with([
        'everywhere here',
        'this device',
    ]);

it('leaves the player signed in on another device when the person signs that device out', function (string $how): void {
    bootAsTheGame();

    $user = User::factory()->create(['deletion_scheduled_at' => Date::now()->subDay()]);

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $otherDeviceSession = DeviceSession::factory()
        ->for($user)
        ->create(['session_id' => Str::random(40)]);

    $web = Auth::guard('web');

    $handler = Session::getHandler();

    $handler->write($otherDeviceSession->session_id, serialize([
        '_token' => Str::random(40),
        playerSessionKey() => $this->player->getKey(),
        $web instanceof SessionGuard ? $web->getName() : 'web' => $user->getKey(),
        'haztakki-auth' => ['remember' => ['choice' => 'week']],
    ]));

    $accountSecurityService = App::make(AccountSecurityService::class);

    match ($how) {
        'by itself' => $accountSecurityService->signOutDevice($user, $otherDeviceSession->identifier(), $current),
        'with the other devices' => $accountSecurityService->signOutOtherDevices($user, $current, SignOutReason::SignedOut),
        'by deleting the account' => App::make(AccountDeletionService::class)->deleteDue(),
    };

    $stored = unserialize($handler->read($otherDeviceSession->session_id));

    expect($stored)
        ->toHaveKey(playerSessionKey(), $this->player->getKey())
        ->toHaveKeys(['_token'])
        ->and(array_keys($stored))
        ->toBe(['_token', playerSessionKey(), '_flash'])
        ->and(
            DeviceSession::query()
                ->whereKey($otherDeviceSession->getKey())
                ->exists(),
        )
        ->toBeFalse();
})
    ->with([
        'by itself',
        'with the other devices',
        'by deleting the account',
    ]);

it('empties the whole session on signing out when the configured guard is the default one', function (): void {
    $user = User::factory()->create();

    Config::set('haztakki-auth.guard', null);

    Auth::setDefaultDriver('web');

    App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());

    Session::put('seat', 4);

    App::make(SignInService::class)->signOut();

    expect(Session::has('seat'))->toBeFalse();
});

function webSessionKey(): string
{
    $guard = Auth::guard('web');

    return $guard instanceof SessionGuard ? $guard->getName() : '';
}

// The store follows the configured session options, so another device's
// session is read back encrypted, or as JSON, when the options say so.
/**
 * @param  array<string, mixed>  $attributes
 */
function storeSession(string $sessionId, array $attributes): Store
{
    $name = Config::string('session.cookie');

    $serialisation = Config::get('session.serialization') ?? 'php';

    $store = Config::get('session.encrypt')
        ? new EncryptedStore($name, Session::getHandler(), App::make(Encrypter::class), $sessionId, $serialisation)
        : new Store($name, Session::getHandler(), $sessionId, $serialisation);

    $store->put($attributes);

    $store->save();

    return $store;
}

/**
 * @return array<string, mixed>
 */
function readStoredSession(Store $store): array
{
    $store->flush();

    $store->start();

    return $store->all();
}

it('keeps the player in another device\'s session however the session options are written', function (mixed $encrypt, string $serialisation): void {
    bootAsTheGame();

    Config::set([
        'session.encrypt' => $encrypt,
        'session.serialization' => $serialisation,
    ]);

    $user = User::factory()->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $others = DeviceSession::factory()
        ->count(2)
        ->for($user)
        ->create();

    $stores = $others->map(fn (DeviceSession $otherSession): Store => storeSession((string) $otherSession->session_id, [
        playerSessionKey() => $this->player->getKey(),
        webSessionKey() => $user->getKey(),
        'password_hash_web' => 'hash',
        'auth' => ['password_confirmed_at' => 1],
    ]));

    App::make(AccountSecurityService::class)->signOutOtherDevices($user, $current, SignOutReason::SignedOut);

    foreach ($stores as $store) {
        $stored = readStoredSession($store);

        expect($stored)
            ->toHaveKey(playerSessionKey(), $this->player->getKey())
            ->not->toHaveKey(webSessionKey())
            ->not->toHaveKey('password_hash_web')
            ->and($stored['auth'] ?? [])
            ->not->toHaveKey('password_confirmed_at');
    }

    expect(DeviceSession::query()->count())->toBe(1);
})
    ->with([
        'encrypted by a "1" from the environment' => ['1', 'php'],
        'encrypted as JSON, as the game writes it' => [true, 'json'],
    ]);

it('writes nothing back for another device whose session has already gone', function (): void {
    bootAsTheGame();

    $user = User::factory()->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $otherDeviceSession = DeviceSession::factory()
        ->for($user)
        ->create();

    App::make(AccountSecurityService::class)->signOutDevice($user, $otherDeviceSession->identifier(), $current);

    expect(Session::getHandler()->read((string) $otherDeviceSession->session_id))->toBe('');
});

it('writes nothing back for another device whose session goes while it\'s being changed', function (): void {
    bootAsTheGame();

    $handler = new class(120) extends ArraySessionHandler
    {
        public int $reads = 0;

        public int $writes = 0;

        public function read(mixed $sessionId): string
        {
            $this->reads++;

            return $this->reads === 1 ? parent::read($sessionId) : '';
        }

        public function write(mixed $sessionId, mixed $payload): bool
        {
            $this->writes++;

            return parent::write($sessionId, $payload);
        }
    };

    Session::extend('vanishing', fn (): ArraySessionHandler => $handler);

    Config::set('session.driver', 'vanishing');

    App::make('session')->forgetDrivers();

    $user = User::factory()->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $otherDeviceSession = DeviceSession::factory()
        ->for($user)
        ->create();

    $handler->write((string) $otherDeviceSession->session_id, serialize([playerSessionKey() => $this->player->getKey()]));

    $handler->writes = 0;

    App::make(AccountSecurityService::class)->signOutDevice($user, $otherDeviceSession->identifier(), $current);

    $remains = DeviceSession::query()
        ->whereKey($otherDeviceSession->getKey())
        ->exists();

    expect($handler->writes)
        ->toBe(0)
        ->and($remains)
        ->toBeFalse();
});

it('empties the whole session on signing out when the default guard is a token guard', function (): void {
    Config::set('auth.guards.api', ['driver' => 'token', 'provider' => 'players']);

    App::instance(ApplicationGuard::class, new ApplicationGuard('api'));

    Auth::setDefaultDriver('api');

    $user = User::factory()->create();

    App::make(SignInService::class)->attemptPassword($user->email, 'password', false, Request::instance());

    Session::put('seat', 4);

    App::make(SignInService::class)->signOut();

    expect(Session::has('seat'))->toBeFalse();
});

it('moves the device to the session\'s new ID when a player signs in, so signing it out still reaches it', function (): void {
    bootAsTheGame();

    $user = User::factory()->create();

    $request = Illuminate\Http\Request::create('/seat', 'POST');

    $request->setLaravelSession(Session::driver());

    Session::start();

    Auth::guard('web')->login($user);

    $middleware = App::make(TrackDeviceSession::class);

    $middleware->handle($request, fn (): Response => new Response('ok'));

    $sessionId = Session::getId();

    $middleware->handle($request, function (): Response {
        Auth::guard('player')->login($this->player);

        return new Response('seated');
    });

    Session::save();

    $device = DeviceSession::query()->sole();

    expect(Session::getId())
        ->not->toBe($sessionId)
        ->and($device->session_id)
        ->toBe(Session::getId());

    $seatId = Session::getId();

    // Signing out from another device, as signing out this one is refused.
    Session::setId(Str::random(40));

    App::make(AccountSecurityService::class)->signOutDevice($user, $device->identifier(), null);

    $stored = unserialize(Session::getHandler()->read($seatId));

    expect($stored)
        ->toHaveKey(playerSessionKey(), $this->player->getKey())
        ->not->toHaveKey(webSessionKey());
});

it('signs the device out when a sign-out reaches the old ID while a player\'s sign-in gives the session a new one', function (): void {
    bootAsTheGame();

    $user = User::factory()->create();

    $request = Illuminate\Http\Request::create('/seat', 'POST');

    $request->setLaravelSession(Session::driver());

    Session::start();

    Auth::guard('web')->login($user);

    $signOutNoticeService = App::make(SignOutNoticeService::class);

    App::make(TrackDeviceSession::class)->handle($request, function () use ($signOutNoticeService): Response {
        // Signed out from elsewhere, before the player's sign-in moves the session on.
        $signOutNoticeService->record(Session::getId(), SignOutReason::SignedOut);

        Auth::guard('player')->login($this->player);

        return new Response('seated');
    });

    expect(Auth::guard('web')->guest())
        ->toBeTrue()
        ->and(Session::has(webSessionKey()))
        ->toBeFalse()
        ->and(Session::get(playerSessionKey()))
        ->toBe($this->player->getKey())
        ->and($signOutNoticeService->forSession(Session::getId())['reason'] ?? null)
        ->toBe(SignOutReason::SignedOut);
});

it('lets a player\'s request through on a device signed out remotely, and redirects an administrator\'s', function (string $path, bool $redirects): void {
    bootAsTheGame();

    Route::get('/play', fn (): string => 'play');

    Route::get('/admin', fn (): string => 'admin')->middleware('auth:web');

    Route::middlewareGroup('staff', ['auth:web']);

    Route::get('/staff', fn (): string => 'staff')->middleware('staff');

    Route::aliasMiddleware('signed-in', Authenticate::class);

    Route::get('/signed-in', fn (): string => 'signed in')->middleware('signed-in:web');

    Route::get('/either', fn (): string => 'either')->middleware('auth:player,web');

    $user = User::factory()->create();

    Session::start();

    Auth::guard('web')->login($user);

    Auth::guard('player')->login($this->player);

    App::make(SignOutNoticeService::class)->record(Session::getId(), SignOutReason::SignedOut);

    // Building the HTTP kernel gives the router its middleware aliases, as a request does.
    App::make(Kernel::class);

    $request = Illuminate\Http\Request::create($path);

    $request->setLaravelSession(Session::driver());

    $request->setRouteResolver(fn (): Illuminate\Routing\Route => Route::getRoutes()->match($request));

    $response = App::make(HandleRemoteSignOut::class)->handle($request, fn (): Response => new Response('through'));

    expect($response->isRedirect())
        ->toBe($redirects)
        ->and(Auth::guard('web')->guest())
        ->toBeTrue()
        ->and(Session::get(playerSessionKey()))
        ->toBe($this->player->getKey());
})
    ->with([
        'a player\'s page' => ['/play', false],
        'an administrator\'s page' => ['/admin', true],
        'a page in a middleware group' => ['/staff', true],
        'a page under another alias' => ['/signed-in', true],
        'a page open to players first' => ['/either', false],
    ]);

it('redirects an administrator\'s route however its auth middleware is named, before it runs', function (string $middleware): void {
    bootAsTheGame();

    Route::middlewareGroup('staff', ['auth:web']);

    Route::aliasMiddleware('signed-in', Authenticate::class);

    $ran = false;

    Route::middleware(['web', HandleRemoteSignOut::class, $middleware])->post('/rooms/close', function () use (&$ran): string {
        $ran = true;

        return 'closed';
    });

    Route::middleware(['web', HandleRemoteSignOut::class])->get('/play', fn (): string => 'play');

    $user = User::factory()->create();

    Session::start();

    Auth::guard('web')->login($user);

    Auth::guard('player')->login($this->player);

    Session::save();

    App::make(SignOutNoticeService::class)->record(Session::getId(), SignOutReason::SignedOut);

    $this->withCookie(Config::string('session.cookie'), Session::getId())
        ->withoutMiddleware(ValidateCsrfToken::class)
        ->post('/rooms/close')
        ->assertRedirect();

    expect($ran)
        ->toBeFalse()
        ->and(Session::get(playerSessionKey()))
        ->toBe($this->player->getKey());

    // Each request starts on the default guard, which auth:web changed for the last.
    Auth::setDefaultDriver('player');

    $this->get('/play')
        ->assertOk()
        ->assertSee('play');
})
    ->with([
        'in a middleware group' => 'staff',
        'under another alias' => 'signed-in:web',
    ]);

it('signs out the session a device moved to while it was being signed out', function (): void {
    bootAsTheGame();

    $user = User::factory()->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $device = DeviceSession::factory()
        ->for($user)
        ->create();

    $movedTo = Str::random(40);

    Session::getHandler()->write($movedTo, serialize([
        playerSessionKey() => $this->player->getKey(),
        webSessionKey() => $user->getKey(),
    ]));

    // Moves the row as a player's sign-in would, after it's read and before it's forgotten.
    App::instance(DeviceSessionService::class, new class(App::make(ImpersonationService::class), App::make(RememberService::class), $device, $movedTo) extends DeviceSessionService
    {
        public function __construct(ImpersonationService $impersonationService, RememberService $rememberService, protected DeviceSession $device, protected string $movedTo)
        {
            parent::__construct($impersonationService, $rememberService);
        }

        public function forget(string $sessionId): void
        {
            if ($sessionId === $this->device->session_id) {
                updateColumns($this->device, ['session_id' => $this->movedTo]);
            }

            parent::forget($sessionId);
        }
    });

    App::make(AccountSecurityService::class)->signOutDevice($user, $device->identifier(), $current);

    $stored = unserialize(Session::getHandler()->read($movedTo));

    $remains = DeviceSession::query()
        ->whereKey($device->getKey())
        ->exists();

    expect($stored)
        ->toHaveKey(playerSessionKey(), $this->player->getKey())
        ->not->toHaveKey(webSessionKey())
        ->and($remains)
        ->toBeFalse()
        ->and(App::make(SignOutNoticeService::class)->forSession($movedTo)['reason'] ?? null)
        ->toBe(SignOutReason::SignedOut);
});

it('signs the device out when a sign-out from elsewhere lands while the session gets a new ID', function (): void {
    bootAsTheGame();

    $user = User::factory()->create();

    $request = Illuminate\Http\Request::create('/seat', 'POST');

    $request->setLaravelSession(Session::driver());

    Session::start();

    Auth::guard('web')->login($user);

    $middleware = App::make(TrackDeviceSession::class);

    $middleware->handle($request, fn (): Response => new Response('ok'));

    // The check reads the old ID first, and the sign-out from elsewhere lands just after.
    App::instance(SignOutNoticeService::class, new class(fn (): mixed => App::make(AccountSecurityService::class)->signOutOtherDevices($user, null, SignOutReason::SignedOut)) extends SignOutNoticeService
    {
        public function __construct(protected Closure $signOutElsewhere) {}

        public function forSession(string $sessionId): ?array
        {
            $signOut = parent::forSession($sessionId);

            ($this->signOutElsewhere)();

            return $signOut;
        }
    });

    App::make(TrackDeviceSession::class)->handle($request, function (): Response {
        Auth::guard('player')->login($this->player);

        return new Response('seated');
    });

    App::forgetInstance(SignOutNoticeService::class);

    $remains = DeviceSession::query()->exists();

    expect($remains)
        ->toBeFalse()
        ->and(App::make(SignOutNoticeService::class)->forSession(Session::getId())['reason'] ?? null)
        ->toBe(SignOutReason::SignedOut);
});

it('keeps a sign-out notice for as long as the session lasts, however short its own expiry', function (): void {
    bootAsTheGame();

    Config::set([
        'session.lifetime' => 120,
        'haztakki-auth.sign_out_notices.expiry_in_minutes' => 5,
    ]);

    $signOutNoticeService = App::make(SignOutNoticeService::class);

    $signOutNoticeService->record('shared-session', SignOutReason::SignedOut);

    $this->travel(119)->minutes();

    expect($signOutNoticeService->forSession('shared-session')['reason'] ?? null)->toBe(SignOutReason::SignedOut);

    $this->travel(2)->minutes();

    expect($signOutNoticeService->forSession('shared-session'))->toBeNull();
});

/**
 * @return array{0: User, 1: DeviceSession}
 */
function staffWithDevice(): array
{
    $user = User::factory()->create();

    $request = Illuminate\Http\Request::create('/admin');

    $request->setLaravelSession(Session::driver());

    Session::start();

    Auth::guard('web')->login($user);

    Auth::guard('player')->login(test()->player);

    App::make(TrackDeviceSession::class)->handle($request, fn (): Response => new Response('ok'));

    Session::save();

    return [$user, DeviceSession::query()->sole()];
}

it('says on the sign-in page that the device was signed out remotely, and only once', function (): void {
    bootAsTheGame();

    Route::middleware(['web', HandleRemoteSignOut::class, 'auth:web'])->get('/admin', fn (): string => 'admin');

    Route::middleware(['web', HandleRemoteSignOut::class])->get('/login', fn (): string => 'login')->name('login');

    [$user, $device] = staffWithDevice();

    $sessionId = Session::getId();

    // Signed out from elsewhere, which takes the sign-in out of this device's stored session.
    Session::setId(Str::random(40));

    App::make(AccountSecurityService::class)->signOutDevice($user, $device->identifier());

    Auth::forgetGuards();

    $response = $this->withCookie(Config::string('session.cookie'), $sessionId)->get('/login');

    $response->assertRedirect(URL::route('login', ['signed_out' => SignOutReason::SignedOut->value]));

    Auth::forgetGuards();

    Auth::setDefaultDriver('player');

    $this->withCookie(Config::string('session.cookie'), Session::getId())
        ->get('/login?signed_out=signed_out')
        ->assertOk()
        ->assertSee('login');

    expect(Session::get(playerSessionKey()))->toBe($this->player->getKey());
});

it('signs the device out however many times its session\'s ID changed during the sign-out', function (): void {
    bootAsTheGame();

    [$user, $device] = staffWithDevice();

    $attributes = Session::all();

    Session::setId(Str::random(40));

    App::make(AccountSecurityService::class)->signOutDevice($user, $device->identifier());

    // Saved by a request already under way, under an ID the sign-out never saw.
    $movedTwice = Str::random(40);

    storeSession($movedTwice, $attributes);

    Session::setId($movedTwice);

    Session::start();

    Auth::forgetGuards();

    expect(Auth::guard('web')->check())->toBeTrue();

    $request = Illuminate\Http\Request::create('/play');

    $request->setLaravelSession(Session::driver());

    App::make(HandleRemoteSignOut::class)->handle($request, fn (): Response => new Response('through'));

    expect(Auth::guard('web')->guest())
        ->toBeTrue()
        ->and(Session::has(webSessionKey()))
        ->toBeFalse()
        ->and(Session::get(playerSessionKey()))
        ->toBe($this->player->getKey());
});

it('leaves a new sign-in alone on a device that was signed out remotely', function (): void {
    bootAsTheGame();

    [$user, $device] = staffWithDevice();

    $sessionId = Session::getId();

    Session::setId(Str::random(40));

    App::make(AccountSecurityService::class)->signOutDevice($user, $device->identifier());

    Session::setId($sessionId);

    Session::start();

    Auth::forgetGuards();

    // On a route without HandleRemoteSignOut, so nothing read the notice first.
    Auth::guard('web')->login($user);

    $request = Illuminate\Http\Request::create('/admin');

    $request->setLaravelSession(Session::driver());

    App::make(HandleRemoteSignOut::class)->handle($request, fn (): Response => new Response('through'));

    expect(Auth::guard('web')->check())->toBeTrue();
});
