<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Haztakki\Auth\AuthConfiguration;
use Illuminate\Database\Eloquent\Attributes\Boot;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\Relation;

/**
 * @mixin Model
 */
trait HasConfiguredIdentifier
{
    #[Boot]
    public static function assignIdentifierWhenCreating(): void
    {
        static::creating(function (Model $model): void {
            AuthConfiguration::identifier()->assign($model);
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
        return AuthConfiguration::identifier()->for($this);
    }

    public function getRouteKeyName(): string
    {
        return AuthConfiguration::identifier()->name();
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

    /**
     * @param  Builder<static>  $query
     */
    #[Scope]
    protected function whereIdentifier(Builder $query, mixed $identifier): void
    {
        AuthConfiguration::identifier()->scope($query, $identifier);
    }
}
