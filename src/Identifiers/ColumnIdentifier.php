<?php

declare(strict_types=1);

namespace Haztakki\Auth\Identifiers;

use Haztakki\Auth\Contracts\Identifier;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use LogicException;

abstract class ColumnIdentifier implements Identifier
{
    /**
     * @var array<string, true>
     */
    protected array $tablesWithColumn = [];

    abstract public function defineColumn(Blueprint $table): void;

    public function name(): string
    {
        return $this->column();
    }

    public function for(Model $model): string
    {
        return (string) $model->getAttribute($this->column());
    }

    public function scope(Builder $query, mixed $identifier): void
    {
        // Postgres fails on a uuid column given anything that isn't one.
        is_string($identifier) && $this->isValid($identifier)
            ? $query->where($query->qualifyColumn($this->column()), $this->normalise($identifier))
            : $query->whereKey([]);
    }

    public function assign(Model $model): void
    {
        $identifier = $model->getAttribute($this->column());

        $this->ensureColumnExists($model);

        $model->setAttribute($this->column(), is_string($identifier) && $identifier !== ''
            ? $this->normalise($identifier)
            : $this->generate());
    }

    protected function normalise(string $identifier): string
    {
        return $identifier;
    }

    // Without this, a table missing the column fails with the database's own error.
    protected function ensureColumnExists(Model $model): void
    {
        $key = $model->getConnectionName().'|'.$model->getTable();

        if (isset($this->tablesWithColumn[$key])) {
            return;
        }

        $hasColumn = $model->getConnection()
            ->getSchemaBuilder()
            ->hasColumn($model->getTable(), $this->column());

        if (! $hasColumn) {
            throw new LogicException(sprintf('The %s table has no %s column for %s. Add it in a migration, as the identifiers documentation shows.', $model->getTable(), $this->column(), static::class));
        }

        $this->tablesWithColumn[$key] = true;
    }

    abstract protected function column(): string;

    abstract protected function generate(): string;

    abstract protected function isValid(string $identifier): bool;
}
