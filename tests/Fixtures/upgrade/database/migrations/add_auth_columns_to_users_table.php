<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfiguration;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table(AuthConfiguration::table('users'), function (Blueprint $table): void {
            $table->string('pending_email')->nullable();
            $table->string('phone')->nullable()->unique();
            $table->string('pending_phone')->nullable();
            $table->timestamp('phone_verified_at')->nullable();
            $table->boolean('pending_phone_removal')->default(false);
            $table->text('two_factor_secret')->nullable();
            $table->text('two_factor_recovery_codes')->nullable();
            $table->timestamp('two_factor_confirmed_at')->nullable();
            $table->timestamp('two_factor_reset_requested_at')->nullable();
            $table->string('trusted_devices_token', 64)->nullable();
            $table->timestamp('password_reset_at')->nullable();
            $table->timestamp('invited_at')->nullable();
            $table->string('invited_via', 16)->nullable();
            $table->timestamp('deletion_scheduled_at')->nullable()->index();
        });
    }

    public function down(): void
    {
        Schema::table(AuthConfiguration::table('users'), function (Blueprint $table): void {
            $table->dropUnique(['phone']);
            $table->dropIndex(['deletion_scheduled_at']);
            $table->dropColumn([
                'pending_email',
                'phone',
                'pending_phone',
                'phone_verified_at',
                'pending_phone_removal',
                'two_factor_secret',
                'two_factor_recovery_codes',
                'two_factor_confirmed_at',
                'two_factor_reset_requested_at',
                'trusted_devices_token',
                'password_reset_at',
                'invited_at',
                'invited_via',
                'deletion_scheduled_at',
            ]);
        });
    }
};
