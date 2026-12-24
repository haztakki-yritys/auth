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

        Schema::create(AuthConfiguration::table('social_accounts'), function (Blueprint $table) use ($identifier): void {
            $table->id();

            if ($identifier instanceof ColumnIdentifier) {
                $identifier->defineColumn($table);
            }

            $table->foreignIdFor(AuthConfiguration::userModel(), 'user_id')->constrained()->cascadeOnDelete();

            $table->string('provider');
            $table->string('provider_user_id');
            $table->string('email')->nullable();
            $table->timestamp('email_verified_at')->nullable();
            $table->timestamp('last_used_at')->nullable();

            $table->timestamp('created_at')->nullable();

            $table->unique([
                'provider',
                'provider_user_id',
            ]);

            $table->index('user_id');
        });
    }
};
