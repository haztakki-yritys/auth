<?php

declare(strict_types=1);

namespace Haztakki\Auth\Identifiers;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Str;

class UlidIdentifier extends ColumnIdentifier
{
    public function defineColumn(Blueprint $table): void
    {
        $table->ulid($this->column())->unique();
    }

    protected function column(): string
    {
        return 'ulid';
    }

    protected function generate(): string
    {
        return (string) Str::ulid();
    }

    protected function isValid(string $identifier): bool
    {
        return Str::isUlid($identifier);
    }

    // ULIDs are stored in upper case, and some databases compare case.
    protected function normalise(string $identifier): string
    {
        return Str::upper($identifier);
    }
}
