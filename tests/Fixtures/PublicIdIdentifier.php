<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests\Fixtures;

use Haztakki\Auth\Identifiers\ColumnIdentifier;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Str;

class PublicIdIdentifier extends ColumnIdentifier
{
    public function defineColumn(Blueprint $table): void
    {
        $table->string($this->column(), 30)->unique();
    }

    protected function column(): string
    {
        return 'public_id';
    }

    protected function generate(): string
    {
        return 'pub_'.Str::lower((string) Str::ulid());
    }

    protected function isValid(string $identifier): bool
    {
        return Str::startsWith($identifier, 'pub_') && Str::isUlid(Str::after($identifier, 'pub_'));
    }
}
