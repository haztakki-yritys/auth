<?php

declare(strict_types=1);

namespace Haztakki\Auth\Identifiers;

use Haztakki\Auth\Contracts\Identifier;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;

class UuidIdentifier implements Identifier
{
    public function name(): string
    {
        return 'uuid';
    }

    public function for(Model $model): string
    {
        return (string) $model->getAttribute('uuid');
    }

    public function scope(Builder $query, mixed $identifier): void
    {
        is_string($identifier) && Str::isUuid($identifier)
            ? $query->where($query->qualifyColumn('uuid'), $identifier)
            : $query->whereKey([]);
    }
}
