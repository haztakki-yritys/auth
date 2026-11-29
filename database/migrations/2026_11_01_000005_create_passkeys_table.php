<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfig;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

/**
 * The passkeys table, in place of laravel/passkeys' own migration, so it
 * has a uuid for the configured identifier and points at the configured
 * users table. An app that already has the table from laravel/passkeys
 * keeps it, and only gains the uuid, filled in for existing rows.
 */
return new class extends Migration
{
    public function up(): void
    {
        $passkeys = AuthConfig::table('passkeys');

        if (Schema::hasTable($passkeys)) {
            $this->addUuidIfMissing($passkeys);

            return;
        }

        Schema::create($passkeys, function (Blueprint $table): void {
            $table->id();
            $table->uuid('uuid')->unique();
            $table->foreignId('user_id')->constrained(AuthConfig::table('users'))->cascadeOnDelete();
            $table->string('name');
            $table->string('credential_id')->unique();
            $table->json('credential');
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();

            $table->index('user_id');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists(AuthConfig::table('passkeys'));
    }

    protected function addUuidIfMissing(string $passkeys): void
    {
        if (Schema::hasColumn($passkeys, 'uuid')) {
            return;
        }

        Schema::table($passkeys, function (Blueprint $table): void {
            $table->uuid('uuid')->nullable()->after('id');
        });

        DB::table($passkeys)
            ->whereNull('uuid')
            ->lazyById()
            ->each(function (object $passkey) use ($passkeys): void {
                DB::table($passkeys)
                    ->where('id', $passkey->id)
                    ->update([
                        'uuid' => (string) Str::uuid(),
                    ]);
            });

        Schema::table($passkeys, function (Blueprint $table): void {
            $table->uuid('uuid')->nullable(false)->change();
            $table->unique('uuid');
        });
    }
};
