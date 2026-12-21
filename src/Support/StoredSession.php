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
 * Another device's session, as the session store keeps it.
 *
 * @internal
 */
class StoredSession
{
    /**
     * Ends the sign-in a stored session holds. A shared session keeps the default
     * guard's part. Only the package's part is taken out, and the rest saved.
     */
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

        $store->forget(CurrentGuard::sessionKeys());

        // Nor is one destroyed since, so its ID never comes back.
        if ($store->getHandler()->read($sessionId) === '') {
            return;
        }

        $store->save();
    }

    /**
     * Holds the session's ID while it's rewritten, where the cache store can lock.
     */
    protected static function lock(string $sessionId): ?Lock
    {
        if (! Cache::getStore() instanceof LockProvider) {
            return null;
        }

        $lock = Cache::lock('haztakki-auth:stored-session:'.$sessionId, static::lockSeconds());

        try {
            $lock->block(static::waitSeconds());
        } catch (LockTimeoutException) {
            return null;
        }

        return $lock;
    }

    protected static function lockSeconds(): int
    {
        return 10;
    }

    protected static function waitSeconds(): int
    {
        return 5;
    }

    /**
     * A store of its own, so the request's session is left as it was. A database handler
     * of its own has no container or state, so the row keeps its user, address, and
     * browser. Its options are read as loosely as Laravel's session manager does.
     */
    protected static function store(string $sessionId): Store
    {
        $name = Config::get('session.cookie');

        $handler = Session::getHandler();

        $handler = $handler instanceof DatabaseSessionHandler
            ? new DatabaseSessionHandler(DB::connection(Config::get('session.connection')), Config::get('session.table'), Config::get('session.lifetime'))
            : $handler;

        $serialization = Config::get('session.serialization') ?? 'php';

        if (Config::get('session.encrypt')) {
            return new EncryptedStore($name, $handler, App::make(Encrypter::class), $sessionId, $serialization);
        }

        return new Store($name, $handler, $sessionId, $serialization);
    }
}
