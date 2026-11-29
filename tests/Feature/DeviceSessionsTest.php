<?php

declare(strict_types=1);

use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Events\DeviceSessionsEnding;
use Haztakki\Auth\Events\SessionsSignedOut;
use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Notifications\PasswordChanged;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Services\SignInService;
use Haztakki\Auth\Services\SignOutNoticeService;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Request;
use Illuminate\Support\Facades\Session;

test('a password change signs out other devices and leaves a notice for them', function () {
    Notification::fake();
    Event::fake([
        DeviceSessionsEnding::class,
    ]);

    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $other = DeviceSession::factory()
        ->for($user)
        ->create();

    App::make(AccountSecurityService::class)->passwordChanged($user, $current->session_id, SignOutReason::PasswordChanged);

    expect(DeviceSession::query()->pluck('session_id')->all())->toBe([
        $current->session_id,
    ])
        ->and(App::make(SignOutNoticeService::class)->forSession($other->session_id)['reason'] ?? null)->toBe(SignOutReason::PasswordChanged);

    Event::assertDispatched(DeviceSessionsEnding::class, fn (DeviceSessionsEnding $event): bool => ! $event->signedOutHere
        && $event->deviceSessions->modelKeys() === [
            $other->getKey(),
        ]);

    Notification::assertSentTo($user, PasswordChanged::class);
});

test('a device is signed out by its identifier but never the current one', function (string $identifier) {
    Config::set('haztakki-auth.identifier', $identifier);

    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $other = DeviceSession::factory()
        ->for($user)
        ->create();

    $accountSecurityService = App::make(AccountSecurityService::class);

    $accountSecurityService->signOutDevice($user, $current->identifier(), $current->session_id);
    $accountSecurityService->signOutDevice($user, $other->identifier(), $current->session_id, 'Lost phone');

    expect(DeviceSession::query()->pluck('session_id')->all())->toBe([
        $current->session_id,
    ])
        ->and(App::make(SignOutNoticeService::class)->forSession($other->session_id)['note'] ?? null)->toBe('Lost phone');
})
    ->with([
        'id',
        'uuid',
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

    App::make(AccountSecurityService::class)->signOutDevice($user, $other->identifier(), $current->session_id);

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

    App::make(AccountSecurityService::class)->signOutOtherDevices($user, $current->session_id, SignOutReason::SignedOut);

    expect(Cookie::queued($recaller)?->getValue())->toStartWith($user->getKey() . '|' . $user->fresh()?->remember_token . '|');
});

test('signing in records the device straight away', function () {
    $user = User::factory()
        ->create();

    $request = Request::instance();
    $request->setLaravelSession(Session::driver());

    App::make(SignInService::class)->signIn($user, false, $request);

    expect($user->deviceSessions()->pluck('session_id')->all())->toBe([
        Session::getId(),
    ]);
});

test('a sign-out notice signs out every request of that session until the session would expire', function () {
    $noticeService = App::make(SignOutNoticeService::class);

    $noticeService->record('signed-out-session', SignOutReason::SignedOut);

    expect($noticeService->forSession('signed-out-session'))->not->toBeNull()
        ->and($noticeService->forSession('signed-out-session'))->not->toBeNull();

    $this->travel(Config::integer('session.lifetime') + 1)->minutes();

    expect($noticeService->forSession('signed-out-session'))->toBeNull();
});

test('the sign-out broadcast names the signed-out devices by identifier, never by session', function () {
    $announced = [];

    App::bind(SessionsSignedOut::class, function ($app, array $parameters) use (&$announced): SessionsSignedOut {
        return $announced[] = new SessionsSignedOut(...$parameters);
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
    $accountSecurityService->signOutDevice($user, $lost->identifier(), $current->session_id);
    $accountSecurityService->signOutOtherDevices($user, $current->session_id, SignOutReason::SignedOut);

    expect(array_map(fn (SessionsSignedOut $event): array => $event->broadcastWith(), $announced))->toBe([
        ['devices' => [$lost->identifier()]],
        ['devices' => [$other->identifier()]],
    ])
        ->and(json_encode($announced))->not->toContain($lost->session_id);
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
