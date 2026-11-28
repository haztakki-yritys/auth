<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfig;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

/**
 * Adds the package's columns to the application's users table. Columns that
 * already exist are left alone, and existing users are given a UUID.
 * "pending_email" and "pending_phone" are not unique: a pending
 * value is unconfirmed, and whoever confirms it first gets it.
 */
return new class extends Migration
{
    public function up(): void
    {
        $users = AuthConfig::table('users');

        if (! Schema::hasColumn($users, 'uuid')) {
            $this->addUuid($users);
        }

        foreach ($this->columns() as $column => $define) {
            if (! Schema::hasColumn($users, $column)) {
                Schema::table($users, $define);
            }
        }
    }

    /**
     * @return array<string, Closure(Blueprint): void>
     */
    protected function columns(): array
    {
        return [
            'pending_email' => function (Blueprint $table): void {
                $table->string('pending_email')->nullable()->index();
            },
            'phone' => function (Blueprint $table): void {
                $table->string('phone')->nullable()->unique();
            },
            'pending_phone' => function (Blueprint $table): void {
                $table->string('pending_phone')->nullable()->index();
            },
            'phone_verified_at' => function (Blueprint $table): void {
                $table->timestamp('phone_verified_at')->nullable();
            },
            'pending_phone_removal' => function (Blueprint $table): void {
                $table->boolean('pending_phone_removal')->default(false);
            },
            'two_factor_secret' => function (Blueprint $table): void {
                $table->text('two_factor_secret')->nullable();
            },
            'two_factor_recovery_codes' => function (Blueprint $table): void {
                $table->text('two_factor_recovery_codes')->nullable();
            },
            'two_factor_confirmed_at' => function (Blueprint $table): void {
                $table->timestamp('two_factor_confirmed_at')->nullable();
            },
        ];
    }

    protected function addUuid(string $users): void
    {
        Schema::table($users, function (Blueprint $table): void {
            $table->uuid('uuid')->nullable()->after('id');
        });

        DB::table($users)
            ->whereNull('uuid')
            ->lazyById()
            ->each(function (object $user) use ($users): void {
                DB::table($users)
                    ->where('id', $user->id)
                    ->update([
                        'uuid' => (string) Str::uuid(),
                    ]);
            });

        Schema::table($users, function (Blueprint $table): void {
            $table->uuid('uuid')->nullable(false)->change();
            $table->unique('uuid');
        });
    }
};
