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
        Schema::create(AuthConfiguration::table('reclaimable_emails'), function (Blueprint $table): void {
            $table->id();

            $table->foreignIdFor(AuthConfiguration::userModel(), 'user_id')->constrained()->cascadeOnDelete();

            $table->string('email')->index();
            $table->timestamp('expires_at')->index();
            $table->boolean('had_two_factor')->default(false);

            $table->timestamp('created_at')->nullable();
        });
    }
};
