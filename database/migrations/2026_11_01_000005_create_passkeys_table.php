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

        Schema::create(AuthConfig::table('passkeys'), function (Blueprint $table) use ($identifier): void {
            $table->id();

            if ($identifier instanceof ColumnIdentifier) {
                $identifier->defineColumn($table);
            }

            $table->foreignIdFor(AuthConfig::userModel(), 'user_id')->constrained()->cascadeOnDelete();
            $table->string('name');
            $table->string('credential_id')->unique();
            $table->json('credential');
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();

            $table->index('user_id');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists(AuthConfig::table('passkeys'));
    }
};
