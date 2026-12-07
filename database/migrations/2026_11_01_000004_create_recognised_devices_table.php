<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfig;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create(AuthConfig::table('recognised_devices'), function (Blueprint $table): void {
            $table->id();
            $table->foreignIdFor(AuthConfig::userModel(), 'user_id')->constrained()->cascadeOnDelete();
            $table->string('device_id');
            $table->string('ip_address', 45)->nullable();
            $table->text('user_agent')->nullable();
            $table->string('country', 2)->nullable();
            $table->timestamp('last_seen_at')->nullable();
            $table->timestamp('created_at')->nullable();

            $table->unique([
                'user_id',
                'device_id',
            ]);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists(AuthConfig::table('recognised_devices'));
    }
};
