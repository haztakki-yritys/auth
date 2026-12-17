<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\DeviceSessionEndReason;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Events\DeviceSessionEnded;
use Haztakki\Auth\Events\SignOutBroadcast;
use Haztakki\Auth\Http\Middleware\HandleRemoteSignOut;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\DeviceSessionService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\SignOutNoticeService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Session;

test('a password change signs out other devices and leaves a notice for them', function () {
    Notification::fake();

    Event::fake([
        DeviceSessionEnded::class,
    ]);

    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $other = DeviceSession::factory()
        ->for($user)
        ->create();

    App::make(AccountSecurityService::class)->passwordChanged($user, $current, SignOutReason::PasswordChanged);

    expect(
        DeviceSession::query()
            ->pluck('session_id')
            ->all(),
    )
        ->toBe([
            $current->session_id,
        ])
        ->and(App::make(SignOutNoticeService::class)->forSession($other->session_id)['reason'] ?? null)
        ->toBe(SignOutReason::PasswordChanged);

    Event::assertDispatchedTimes(DeviceSessionEnded::class, 1);

    Event::assertDispatched(DeviceSessionEnded::class, fn (DeviceSessionEnded $event): bool => $event->reason === DeviceSessionEndReason::SignedOutRemotely
        && $event->deviceSession->is($other));

    Notification::assertSentTo($user, PasswordChanged::class);
});

test('a device is signed out by its identifier but never the current one', function (string $identifier) {
    useIdentifier($identifier);

    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $other = DeviceSession::factory()
        ->for($user)
        ->create();

    $accountSecurityService = App::make(AccountSecurityService::class);

    $accountSecurityService->signOutDevice($user, $current->identifier(), $current);
    $accountSecurityService->signOutDevice($user, $other->identifier(), $current, 'Lost phone');

    expect(
        DeviceSession::query()
            ->pluck('session_id')
            ->all(),
    )
        ->toBe([
            $current->session_id,
        ])
        ->and(App::make(SignOutNoticeService::class)->forSession($other->session_id)['note'] ?? null)
        ->toBe('Lost phone');
})
    ->with([
        'id',
        'uuid',
        'ulid',
        'sqid',
    ]);

test('signing out another device stops its remember me cookie signing it back in', function () {
    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $other = DeviceSession::factory()
        ->for($user)
        ->create();

    $oldToken = $user->remember_token;

    App::make(AccountSecurityService::class)->signOutDevice($user, $other, $current);

    expect($user->fresh()?->remember_token)->not->toBe($oldToken);
});

test('the remember me cookie of the browser doing the sign-out is renewed', function () {
    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    DeviceSession::factory()
        ->for($user)
        ->create();

    $recaller = Auth::guard()->getRecallerName();

    Auth::login($user);
    Request::instance()->cookies->set($recaller, 'old');

    App::make(AccountSecurityService::class)->signOutOtherDevices($user, $current, SignOutReason::SignedOut);

    expect(Cookie::queued($recaller)?->getValue())->toStartWith($user->getKey().'|'.$user->fresh()?->remember_token.'|');
});

test('signing in records the device straight away', function () {
    $user = User::factory()
        ->create();

    $request = Request::instance();
    $request->setLaravelSession(Session::driver());

    App::make(SignInService::class)->signInWithoutChallenge($user, false, $request);

    expect(
        $user->deviceSessions()
            ->pluck('session_id')
            ->all(),
    )->toBe([
        Session::getId(),
    ]);
});

test('a sign-out notice signs out every request of that session until the session would expire', function () {
    $signOutNoticeService = App::make(SignOutNoticeService::class);

    $signOutNoticeService->record('signed-out-session', SignOutReason::SignedOut);

    expect($signOutNoticeService->forSession('signed-out-session'))
        ->not->toBeNull()
        ->and($signOutNoticeService->forSession('signed-out-session'))
        ->not->toBeNull();

    $this->travel(Config::integer('session.lifetime') + 1)->minutes();

    expect($signOutNoticeService->forSession('signed-out-session'))->toBeNull();
});

test('the sign-out broadcast names the signed-out devices by identifier, never by session', function () {
    $announced = [];

    App::bind(SignOutBroadcast::class, function ($app, array $parameters) use (&$announced): SignOutBroadcast {
        return $announced[] = new SignOutBroadcast(...$parameters);
    });

    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $lost = DeviceSession::factory()
        ->for($user)
        ->create();

    $other = DeviceSession::factory()
        ->for($user)
        ->create();

    $accountSecurityService = App::make(AccountSecurityService::class);
    $accountSecurityService->signOutDevice($user, $lost->identifier(), $current);
    $accountSecurityService->signOutOtherDevices($user, $current, SignOutReason::SignedOut);

    expect(array_map(fn (SignOutBroadcast $event): array => $event->broadcastWith(), $announced))
        ->toBe([
            ['devices' => [$lost->identifier()]],
            ['devices' => [$other->identifier()]],
        ])
        ->and(json_encode($announced))
        ->not->toContain($lost->session_id);
});

test('a user knows which device they are using now', function () {
    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create([
            'session_id' => Session::getId(),
        ]);

    DeviceSession::factory()
        ->for($user)
        ->create();

    expect($user->currentDevice()?->is($current))->toBeTrue();
});

test('signing out other devices stops remember cookies even when no other device is listed', function () {
    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $oldToken = $user->remember_token;

    App::make(AccountSecurityService::class)->signOutOtherDevices($user, $current, SignOutReason::SignedOut);

    expect($user->fresh()?->remember_token)->not->toBe($oldToken);
});

test('a device signed out from elsewhere leaves the remember token alone', function () {
    $user = User::factory()
        ->create();

    $user->forceFill(['remember_token' => 'shared-token'])->save();

    Auth::login($user);

    App::make(SignInService::class)->signOutThisDevice();

    expect($user->fresh()?->remember_token)
        ->toBe('shared-token')
        ->and(Auth::check())
        ->toBeFalse();
});

test('a sign-out notice with an unknown reason still signs the session out', function () {
    Cache::put('remote-sign-out.session.old-session', ['reason' => 'no_longer_a_reason', 'note' => null], Date::now()->addHour());

    expect(App::make(SignOutNoticeService::class)->forSession('old-session')['reason'] ?? null)->toBe(SignOutReason::SignedOut);
});

test('a device turned into JSON hides its session', function () {
    $device = DeviceSession::factory()
        ->for(User::factory())
        ->create();

    expect($device->toArray())->not->toHaveKeys(['session_id', 'user_id']);
});

test('signing someone out everywhere without device sessions ends their remember cookies', function () {
    Config::set('haztakki-auth.features.device_sessions', false);

    $user = User::factory()->create(['remember_token' => 'old-token']);

    App::make(AccountSecurityService::class)->signOutEverywhere($user);

    expect($user->fresh()?->remember_token)->not->toBe('old-token');
});

test('signing someone out everywhere ends every session with a notice', function () {
    $user = User::factory()->create(['remember_token' => 'old-token']);

    $sessions = DeviceSession::factory()
        ->for($user)
        ->count(2)
        ->create();

    App::make(AccountSecurityService::class)->signOutEverywhere($user);

    expect(
        DeviceSession::query()
            ->where('user_id', $user->getKey())
            ->exists(),
    )
        ->toBeFalse()
        ->and($user->fresh()?->remember_token)
        ->not->toBe('old-token')
        ->and($sessions->every(fn (DeviceSession $session): bool => App::make(SignOutNoticeService::class)->forSession($session->session_id) !== null))
        ->toBeTrue();
});

test('a device signed out from elsewhere is signed out on its next request, with its note', function () {
    Route::middleware(['web', HandleRemoteSignOut::class])->get('/dashboard', fn (): string => (string) Session::getId());

    $user = User::factory()
        ->create();

    $sessionId = $this->actingAs($user)
        ->get('/dashboard')
        ->getContent();

    App::make(SignOutNoticeService::class)->record((string) $sessionId, SignOutReason::SignedOut, 'Lost phone');

    $response = $this->withCookie(Config::string('session.cookie'), (string) $sessionId)->get('/dashboard');

    $response->assertRedirectContains('signed_out=signed_out');

    parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);

    expect(App::make(SignOutNoticeService::class)->findNote($query['note'] ?? null))
        ->toBe('Lost phone')
        ->and(Auth::check())
        ->toBeFalse();
});

test('a request carries on when there is no sign-out notice', function () {
    Route::middleware(['web', HandleRemoteSignOut::class])->get('/dashboard', fn (): string => 'dashboard');

    $this->actingAs(User::factory()->create())
        ->get('/dashboard')
        ->assertOk()
        ->assertSee('dashboard');
});

test('a device\'s last activity is only written again after the refresh interval', function () {
    Config::set('haztakki-auth.device_sessions.refresh_interval_in_seconds', 60);
    $user = User::factory()->create();
    $deviceSessionService = App::make(DeviceSessionService::class);

    $deviceSessionService->touch($user, 'session-a', '127.0.0.1', 'Agent');

    $first = DeviceSession::query()
        ->where('session_id', 'session-a')
        ->value('last_activity');

    Date::setTestNow(Date::now()->addSeconds(30));
    $deviceSessionService->touch($user, 'session-a', '127.0.0.1', 'Agent');

    expect(
        DeviceSession::query()
            ->where('session_id', 'session-a')
            ->value('last_activity'),
    )->toBe($first);

    Date::setTestNow(Date::now()->addSeconds(31));
    $deviceSessionService->touch($user, 'session-a', '127.0.0.1', 'Agent');

    expect(
        DeviceSession::query()
            ->where('session_id', 'session-a')
            ->value('last_activity'),
    )->toBeGreaterThan($first);
});

test('recording a device ends the person\'s expired devices, and pruning ends the rest, as expired', function () {
    Event::fake([DeviceSessionEnded::class]);
    Config::set('session.lifetime', '120');
    $user = User::factory()->create();

    $expired = DeviceSession::factory()
        ->for($user)
        ->create(['last_activity' => Date::now()
            ->subHours(3)
            ->getTimestamp()]);

    $otherExpired = DeviceSession::factory()->create(['last_activity' => Date::now()
        ->subHours(3)
        ->getTimestamp()]);

    App::make(DeviceSessionService::class)->touch($user, 'fresh-session', '127.0.0.1', 'Agent');

    expect(
        DeviceSession::query()
            ->whereKey($expired->getKey())
            ->exists(),
    )
        ->toBeFalse()
        ->and(App::make(DeviceSessionService::class)->prune())
        ->toBe(1)
        ->and(
            DeviceSession::query()
                ->whereKey($otherExpired->getKey())
                ->exists(),
        )
        ->toBeFalse();

    Event::assertDispatchedTimes(DeviceSessionEnded::class, 2);
    Event::assertDispatched(DeviceSessionEnded::class, fn (DeviceSessionEnded $event): bool => $event->reason === DeviceSessionEndReason::Expired);
});

test('signing out here ends this device as signed out', function () {
    Event::fake([DeviceSessionEnded::class]);
    $user = User::factory()->create();

    DeviceSession::factory()
        ->for($user)
        ->create(['session_id' => 'this-session']);

    App::make(DeviceSessionService::class)->release($user, 'this-session');

    Event::assertDispatched(DeviceSessionEnded::class, fn (DeviceSessionEnded $event): bool => $event->reason === DeviceSessionEndReason::SignedOut);
});
