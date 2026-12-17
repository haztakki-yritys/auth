<?php

declare(strict_types=1);

namespace Haztakki\Auth\Identifiers;

use Haztakki\Auth\Contracts\Identifier;
use Haztakki\Auth\Support\Strings;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;
use LogicException;
use RedExplosion\Sqids\Sqids;
use RedExplosion\Sqids\Support\Config;

class SqidIdentifier implements Identifier
{
    public function __construct()
    {
        if (! $this->libraryIsInstalled()) {
            throw new LogicException('The sqid identifier needs red-explosion/laravel-sqids. Install it with "composer require red-explosion/laravel-sqids".');
        }
    }

    public function name(): string
    {
        return 'sqid';
    }

    public function for(Model $model): string
    {
        $key = $model->getKey();

        if (! is_int($key)) {
            return '';
        }

        $prefix = $this->prefix($model);

        return ($prefix === null ? '' : $prefix.Config::separator()).Sqids::encodeId($model::class, $key);
    }

    public function scope(Builder $query, mixed $identifier): void
    {
        $key = is_string($identifier) ? $this->key($query->getModel(), $identifier) : null;

        $query->whereKey($key ?? []);
    }

    public function assign(Model $model): void {}

    protected function key(Model $model, string $identifier): ?int
    {
        $sqid = Str::afterLast($identifier, Config::separator());

        if (Str::length($sqid) < Config::minLength()) {
            return null;
        }

        return Sqids::decodeId($model::class, $sqid)[0] ?? null;
    }

    protected function prefix(Model $model): ?string
    {
        $own = method_exists($model, 'getSqidPrefix') ? $model->getSqidPrefix() : null;

        return Strings::filled($own) ?? Strings::filled(Config::prefixClass()?->prefix($model::class));
    }

    protected function libraryIsInstalled(): bool
    {
        return class_exists(Sqids::class);
    }
}
