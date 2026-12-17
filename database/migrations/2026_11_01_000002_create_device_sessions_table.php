<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Identifiers\ColumnIdentifier;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        $identifier = AuthConfig::identifier();

        Schema::create(AuthConfig::table('device_sessions'), function (Blueprint $table) use ($identifier): void {
            $table->id();

            if ($identifier instanceof ColumnIdentifier) {
                $identifier->defineColumn($table);
            }

            $table->foreignIdFor(AuthConfig::userModel(), 'user_id')->constrained()->cascadeOnDelete();
            $table->string('session_id')->unique();
            $table->string('ip_address', 45)->nullable();
            $table->text('user_agent')->nullable();
            $table->integer('last_activity');
            $table->string('remember_choice')->nullable();
            $table->timestamp('remembered_until')->nullable();

            $table->index([
                'user_id',
                'last_activity',
            ]);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists(AuthConfig::table('device_sessions'));
    }
};
