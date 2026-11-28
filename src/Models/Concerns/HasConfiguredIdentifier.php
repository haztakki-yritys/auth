<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models\Concerns;

use Haztakki\Auth\AuthConfig;
use Illuminate\Database\Eloquent\Attributes\Scope;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;

/**
 * Shows the model outside the app by the identifier the app chose in the
 * "identifier" config: its id, uuid or sqid. The numeric key stays the
 * internal key, and a value that can't be an identifier finds nothing.
 *
 * @mixin Model
 */
trait HasConfiguredIdentifier
{
    use HasSqids;

    public static function bootHasConfiguredIdentifier(): void
    {
        static::creating(function (Model $model): void {
            $uuid = $model->getAttribute('uuid');

            if (! is_string($uuid) || $uuid === '') {
                $model->setAttribute('uuid', (string) Str::uuid());
            }
        });
    }

    public static function identifierName(): string
    {
        return AuthConfig::identifier();
    }

    public static function findByIdentifier(mixed $identifier): ?static
    {
        return static::query()
            ->whereIdentifier($identifier)
            ->first();
    }

    public function identifier(): string
    {
        return (string) $this->getAttribute(static::identifierName());
    }

    public function getRouteKeyName(): string
    {
        return static::identifierName();
    }

    /**
     * @param  Builder<static>  $query
     * @param  mixed  $value
     * @param  string|null  $field
     * @return Builder<static>
     */
    public function resolveRouteBindingQuery($query, $value, $field = null): Builder
    {
        if ($field !== null && $field !== static::identifierName()) {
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
        match (static::identifierName()) {
            'sqid' => $query->whereKey($this->keyFromSqidValue($identifier) ?? []),
            'uuid' => $this->isUuid($identifier) ? $query->where($this->qualifyColumn('uuid'), $identifier) : $query->whereKey([]),
            default => $this->isKey($identifier) ? $query->whereKey((int) $identifier) : $query->whereKey([]),
        };
    }

    protected function keyFromSqidValue(mixed $identifier): ?int
    {
        return is_string($identifier) ? static::keyFromSqid($identifier) : null;
    }

    protected function isUuid(mixed $identifier): bool
    {
        return is_string($identifier) && Str::isUuid($identifier);
    }

    /**
     * Postgres fails on a key column given anything but digits, so
     * anything else, or a number too long for it, finds nothing.
     */
    protected function isKey(mixed $identifier): bool
    {
        return is_int($identifier) || (is_string($identifier) && ctype_digit($identifier) && strlen($identifier) <= 18);
    }
}
