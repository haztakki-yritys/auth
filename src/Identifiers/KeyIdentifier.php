<?php

declare(strict_types=1);

namespace Haztakki\Auth\Identifiers;

use Haztakki\Auth\Contracts\Identifier;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;

class KeyIdentifier implements Identifier
{
    public function name(): string
    {
        return 'id';
    }

    public function for(Model $model): string
    {
        return (string) $model->getKey();
    }

    public function scope(Builder $query, mixed $identifier): void
    {
        if (! in_array($query->getModel()->getKeyType(), ['int', 'integer'], true)) {
            $this->scopeToString($query, $identifier);

            return;
        }

        $this->isKey($identifier) ? $query->whereKey((int) $identifier) : $query->whereKey([]);
    }

    public function assign(Model $model): void {}

    // Applications store ULIDs and UUIDs in either case, and some databases compare case.
    /**
     * @param  Builder<covariant Model>  $query
     */
    protected function scopeToString(Builder $query, mixed $identifier): void
    {
        is_string($identifier) && (Str::isUlid($identifier) || Str::isUuid($identifier))
            ? $query->whereKey([Str::lower($identifier), Str::upper($identifier)])
            : $query->whereKey([]);
    }

    protected function isKey(mixed $identifier): bool
    {
        // Postgres fails on a key given anything but digits, or a number too long for a bigint.
        return is_int($identifier) || (is_string($identifier) && ctype_digit($identifier) && strlen($identifier) <= 18);
    }
}
