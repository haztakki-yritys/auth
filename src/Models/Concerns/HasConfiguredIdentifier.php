<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Haztakki\Auth\AuthConfig;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Support\Str;

/**
 * @mixin Model
 */
trait HasConfiguredIdentifier
{
    public static function bootHasConfiguredIdentifier(): void
    {
        static::creating(function (self $model): void {
            $uuid = $model->getAttribute('uuid');

            if ($model->generatesUuid() && (! is_string($uuid) || $uuid === '')) {
                $model->setAttribute('uuid', (string) Str::uuid7());
            }
        });
    }

    public static function findByIdentifier(mixed $identifier): ?static
    {
        return static::query()
            ->whereIdentifier($identifier)
            ->first();
    }

    public function identifier(): string
    {
        return AuthConfig::identifier()->for($this);
    }

    public function getRouteKeyName(): string
    {
        return AuthConfig::identifier()->name();
    }

    public function getRouteKey(): string
    {
        return $this->identifier();
    }

    /**
     * @param  Model|Builder<static>|Relation<static, Model, mixed>  $query
     * @param  mixed  $value
     * @param  string|null  $field
     * @return Builder<static>|Relation<static, Model, mixed>
     */
    public function resolveRouteBindingQuery($query, $value, $field = null): Builder|Relation
    {
        // Laravel passes the model itself, not a builder, for a scoped child binding.
        if ($query instanceof Model) {
            /**
             * @var Builder<static> $query
             */
            $query = $query->newQuery();
        }

        if ($field !== null && $field !== $this->getRouteKeyName()) {
            return $query->where($field, $value);
        }

        $query->whereIdentifier($value);

        return $query;
    }

    protected function generatesUuid(): bool
    {
        return true;
    }

    /**
     * @param  Builder<static>  $query
     */
    #[Scope]
    protected function whereIdentifier(Builder $query, mixed $identifier): void
    {
        AuthConfig::identifier()->scope($query, $identifier);
    }
}
