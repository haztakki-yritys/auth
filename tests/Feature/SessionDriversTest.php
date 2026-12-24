<?php

declare(strict_types=1);

use Haztakki\Auth\Models\DeviceSession;
use Haztakki\Auth\Services\AccountDeletionService;
use Haztakki\Auth\Services\AccountSecurityService;
use Haztakki\Auth\Support\ApplicationGuard;
use Haztakki\Auth\Tests\Fixtures\User;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Session\CacheBasedSessionHandler;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Facades\Session;
use Illuminate\Support\Str;

function useSessionDriver(string $driver): void
{
    match ($driver) {
        'file' => useSessionFolder(),
        'redis' => ensureRedisIsRunning(),
        'database' => Schema::create('sessions', function (Blueprint $table): void {
            $table->string('id')->primary();

            $table->foreignId('user_id')
                ->nullable()
                ->index();

            $table->string('ip_address', 45)->nullable();

            $table->text('user_agent')->nullable();

            $table->longText('payload');

            $table->integer('last_activity')->index();
        }),
    };

    Config::set('session.driver', $driver);

    App::make('session')->forgetDrivers();
}

function useSessionFolder(): void
{
    $folder = sys_get_temp_dir().'/haztakki-auth-sessions-'.Str::random(8);

    File::ensureDirectoryExists($folder);

    Config::set('session.files', $folder);

    test()->beforeApplicationDestroyed(fn (): bool => File::deleteDirectory($folder));
}

function ensureRedisIsRunning(): void
{
    try {
        Redis::connection()->ping();
    } catch (Throwable) {
        test()->markTestSkipped('Redis is not running.');
    }
}

it('ends a device\'s session when signing it out, whichever driver stores it', function (string $driver): void {
    useSessionDriver($driver);

    $user = User::factory()
        ->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $otherDeviceSession = DeviceSession::factory()
        ->for($user)
        ->create([
            'session_id' => Str::random(40),
        ]);

    $handler = Session::getHandler();

    $handler->write($otherDeviceSession->session_id, serialize([
        'signed_in' => true,
    ]));

    expect($handler->read($otherDeviceSession->session_id))->not->toBe('');

    App::make(AccountSecurityService::class)->signOutDevice($user, $otherDeviceSession->identifier(), $current);

    expect($handler->read($otherDeviceSession->session_id))
        ->toBe('')
        ->and(
            DeviceSession::query()
                ->whereKey($otherDeviceSession->getKey())
                ->exists(),
        )
        ->toBeFalse();
})
    ->with([
        'file',
        'redis',
        'database',
    ]);

it('ends every session when deleting an account, even when one has already gone from the store', function (): void {
    Session::extend('forgetful', fn (): CacheBasedSessionHandler => new CacheBasedSessionHandler(Cache::store('array'), 120));

    Config::set('session.driver', 'forgetful');

    App::make('session')->forgetDrivers();

    $user = User::factory()->create(['deletion_scheduled_at' => Date::now()->subDay()]);

    $gone = DeviceSession::factory()
        ->for($user)
        ->create();

    $live = DeviceSession::factory()
        ->for($user)
        ->create();

    $handler = Session::getHandler();

    $handler->write($live->session_id, serialize(['signed_in' => true]));

    expect($handler->read($gone->session_id))
        ->toBe('')
        ->and($handler->read($live->session_id))
        ->not->toBe('');

    App::make(AccountDeletionService::class)->deleteDue();

    expect($handler->read($live->session_id))->toBe('');
});

it('keeps the default guard\'s part of another device\'s session, whichever driver stores it', function (string $driver): void {
    useSessionDriver($driver);

    Config::set('auth.guards.player', ['driver' => 'session', 'provider' => 'users']);

    Config::set('haztakki-auth.guard', 'web');

    App::instance(ApplicationGuard::class, new ApplicationGuard('player'));

    $user = User::factory()->create();

    $current = DeviceSession::factory()
        ->for($user)
        ->create();

    $otherDeviceSession = DeviceSession::factory()
        ->for($user)
        ->create(['session_id' => Str::random(40)]);

    $handler = Session::getHandler();

    $handler->write($otherDeviceSession->session_id, serialize(['_token' => Str::random(40), 'seat' => 4, 'haztakki-auth' => ['remember' => 'week']]));

    if ($driver === 'database') {
        DB::table('sessions')
            ->where('id', $otherDeviceSession->session_id)
            ->update(['ip_address' => '10.0.0.9']);
    }

    App::make(AccountSecurityService::class)->signOutDevice($user, $otherDeviceSession->identifier(), $current);

    $stored = unserialize((clone $handler)->read($otherDeviceSession->session_id));

    expect($stored['seat'] ?? null)
        ->toBe(4)
        ->and($stored)
        ->not->toHaveKey('haztakki-auth');

    if ($driver === 'database') {
        expect(
            DB::table('sessions')
                ->where('id', $otherDeviceSession->session_id)
                ->value('ip_address'),
        )
            ->toBe('10.0.0.9');
    }
})
    ->with([
        'file',
        'redis',
        'database',
    ]);
