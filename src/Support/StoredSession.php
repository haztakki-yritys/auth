<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Illuminate\Contracts\Cache\Lock;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Session\DatabaseSessionHandler;
use Illuminate\Session\EncryptedStore;
use Illuminate\Session\Store;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Session;

/**
 * @internal
 */
class StoredSession
{
    // A shared session keeps the default guard's part, so only
    // the package's part is taken out, and the rest saved.
    public static function end(string $sessionId): void
    {
        if (! CurrentGuard::sharesSession()) {
            Session::getHandler()->destroy($sessionId);

            return;
        }

        $lock = static::lock($sessionId);

        try {
            static::rewrite($sessionId);
        } finally {
            $lock?->release();
        }
    }

    protected static function rewrite(string $sessionId): void
    {
        $store = static::store($sessionId);

        $store->start();

        // A session already gone from the store reads as empty, and isn't written back.
        if ($store->except(['_token']) === []) {
            return;
        }

        $device = $store->get(CurrentGuard::deviceSessionKey());

        $store->forget(CurrentGuard::sessionKeys());

        // The device's next request finds its sign-out notice by this.
        if ($device !== null) {
            $store->put(CurrentGuard::deviceSessionKey(), $device);
        }

        // Nor is one destroyed since, so its ID never comes back.
        if ($store->getHandler()->read($sessionId) === '') {
            return;
        }

        $store->save();
    }

    protected static function lock(string $sessionId): ?Lock
    {
        if (! Cache::getStore() instanceof LockProvider) {
            return null;
        }

        $lock = Cache::lock('haztakki-auth:stored-session:'.$sessionId, static::lockInSeconds());

        try {
            $lock->block(static::waitInSeconds());
        } catch (LockTimeoutException) {
            return null;
        }

        return $lock;
    }

    protected static function lockInSeconds(): int
    {
        return 10;
    }

    protected static function waitInSeconds(): int
    {
        return 5;
    }

    // A store of its own leaves the request's session as it was, and a database handler
    // of its own has no container or state, so the row keeps its user, address, and
    // browser. Its options are read as loosely as Laravel's session manager does.
    protected static function store(string $sessionId): Store
    {
        $name = Config::get('session.cookie');

        $handler = Session::getHandler();

        $handler = $handler instanceof DatabaseSessionHandler
            ? new DatabaseSessionHandler(DB::connection(Config::get('session.connection')), Config::get('session.table'), Config::get('session.lifetime'))
            : $handler;

        $serialisation = Config::get('session.serialization') ?? 'php';

        if (Config::get('session.encrypt')) {
            return new EncryptedStore($name, $handler, App::make(Encrypter::class), $sessionId, $serialisation);
        }

        return new Store($name, $handler, $sessionId, $serialisation);
    }
}
