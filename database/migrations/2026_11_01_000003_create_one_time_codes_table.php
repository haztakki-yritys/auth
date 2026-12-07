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
        Schema::create(AuthConfig::table('one_time_codes'), function (Blueprint $table): void {
            $table->id();
            $table->foreignIdFor(AuthConfig::userModel(), 'user_id')->nullable()->constrained()->nullOnDelete();
            $table->string('purpose');
            $table->string('phone')->nullable();
            $table->string('email')->nullable();
            $table->string('code_hash');
            $table->unsignedTinyInteger('attempts')->default(0);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('consumed_at')->nullable();
            $table->timestamps();

            $table->index([
                'phone',
                'purpose',
            ]);

            $table->index([
                'email',
                'purpose',
            ]);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists(AuthConfig::table('one_time_codes'));
    }
};
