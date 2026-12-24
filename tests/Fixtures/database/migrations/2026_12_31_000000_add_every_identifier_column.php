<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

// The package's migrations add only the configured identifier's
// column, so every one is here, nullable, for tests to use.
return new class extends Migration
{
    public function up(): void
    {
        foreach (['users', 'device_sessions', 'passkeys', 'social_accounts'] as $name) {
            Schema::table($name, function (Blueprint $table) use ($name): void {
                Schema::hasColumn($name, 'ulid')
                    ? $table->ulid()->nullable()->change()
                    : $table->ulid()->nullable()->unique();

                if (! Schema::hasColumn($name, 'uuid')) {
                    $table->uuid()->nullable()->unique();
                }

                $table->string('public_id', 30)->nullable()->unique();
            });
        }
    }
};
