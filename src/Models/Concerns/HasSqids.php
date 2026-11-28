<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Illuminate\Support\Str;
use RedExplosion\Sqids\Concerns\HasSqids as BaseHasSqids;
use RedExplosion\Sqids\Sqids;
use RedExplosion\Sqids\Support\Config;

/**
 * The library decodes with the class that uses its trait, but encodes
 * with the model's own class. An application model that extends a
 * package model under another name would then fail to decode its
 * own sqids, so this decodes with the model's own class too.
 */
trait HasSqids
{
    use BaseHasSqids;

    public static function keyFromSqid(string $sqid): ?int
    {
        $sqid = Str::afterLast($sqid, Config::separator());

        if (Str::length($sqid) < Config::minLength()) {
            return null;
        }

        return Sqids::decodeId(static::class, $sqid)[0] ?? null;
    }
}
