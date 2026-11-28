<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfig;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

/**
 * Gives laravel/passkeys' table a uuid, so passkeys can be shown by the
 * configured identifier. It does nothing when there is no passkeys
 * table or it already has the column, and fills in existing rows.
 */
return new class extends Migration
{
    public function up(): void
    {
        $passkeys = (new (AuthConfig::passkeyModel()))->getTable();

        if (! Schema::hasTable($passkeys) || Schema::hasColumn($passkeys, 'uuid')) {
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
