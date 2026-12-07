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
        Schema::create(AuthConfig::table('reclaimable_emails'), function (Blueprint $table): void {
            $table->id();
            $table->foreignIdFor(AuthConfig::userModel(), 'user_id')->constrained()->cascadeOnDelete();
            $table->string('email')->index();
            $table->timestamp('expires_at')->index();
            $table->boolean('had_two_factor')->default(false);
            $table->timestamp('created_at')->nullable();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists(AuthConfig::table('reclaimable_emails'));
    }
};
