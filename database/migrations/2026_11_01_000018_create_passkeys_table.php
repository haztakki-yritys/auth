<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Identifiers\ColumnIdentifier;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        $identifier = AuthConfiguration::identifier();

        Schema::create(AuthConfiguration::table('passkeys'), function (Blueprint $table) use ($identifier): void {
            $table->id();

            if ($identifier instanceof ColumnIdentifier) {
                $identifier->defineColumn($table);
            }

            $table->foreignIdFor(AuthConfiguration::userModel(), 'user_id')->constrained()->cascadeOnDelete();

            $table->string('name');
            $table->string('credential_id')->unique();
            $table->json('credential');
            $table->timestamp('last_used_at')->nullable();

            $table->timestamps();

            $table->index('user_id');
        });
    }
};
