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
        Schema::create(AuthConfiguration::table('security_events'), function (Blueprint $table): void {
            $table->id();

            $table->foreignIdFor(AuthConfiguration::userModel(), 'user_id')->constrained()->cascadeOnDelete();
            $table->foreignIdFor(AuthConfiguration::userModel(), 'impersonator_id')->nullable()->constrained()->nullOnDelete();

            $table->string('type');
            $table->string('ip_address', 45)->nullable();
            $table->text('user_agent')->nullable();
            $table->json('details')->nullable();

            $table->timestamp('created_at');

            $table->index([
                'user_id',
                'created_at',
            ]);
        });
    }
};
