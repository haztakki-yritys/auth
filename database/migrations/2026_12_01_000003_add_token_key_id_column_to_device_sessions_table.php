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
        Schema::table(AuthConfig::table('device_sessions'), function (Blueprint $table): void {
            $table->string('token_key_id', 16)->nullable()->index();
        });
    }
};
