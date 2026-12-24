<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfiguration;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table(AuthConfiguration::table('device_sessions'), function (Blueprint $table): void {
            $table->string('session_id')->nullable()->change();
            $table->char('token_hash', 64)->nullable()->unique();
            $table->string('token_key_id', 16)->nullable()->index();
            $table->string('dpop_jkt', 43)->nullable();
            $table->json('abilities')->nullable();
            $table->string('client_name', 100)->nullable();
            $table->string('client_platform', 50)->nullable();
            $table->string('client_version', 50)->nullable();
            $table->string('device_name', 100)->nullable();
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('confirmed_at')->nullable();
            $table->string('confirmed_method')->nullable();
            $table->timestamp('created_at')->nullable();
        });

        // A row is either a browser session or an application's token, never both and never neither.
        if (in_array(DB::getDriverName(), ['mysql', 'mariadb', 'pgsql'], true)) {
            DB::statement(sprintf(
                'alter table %s add constraint %s check ((session_id is null) <> (token_hash is null))',
                DB::getQueryGrammar()->wrapTable(AuthConfiguration::table('device_sessions')),
                $this->constraintName(),
            ));
        }
    }

    public function down(): void
    {
        if (in_array(DB::getDriverName(), ['mysql', 'mariadb', 'pgsql'], true)) {
            DB::statement(sprintf(
                // MySQL drops a check by its own words. MariaDB and Postgres drop any constraint.
                $this->isMySql() ? 'alter table %s drop check %s' : 'alter table %s drop constraint %s',
                DB::getQueryGrammar()->wrapTable(AuthConfiguration::table('device_sessions')),
                $this->constraintName(),
            ));
        }

        // Tokens have no session, so they can't be kept once the column needs one again.
        DB::table(AuthConfiguration::table('device_sessions'))
            ->whereNull('session_id')
            ->delete();

        Schema::table(AuthConfiguration::table('device_sessions'), function (Blueprint $table): void {
            $table->dropUnique(['token_hash']);
            $table->dropIndex(['token_key_id']);
            $table->dropColumn([
                'token_hash',
                'token_key_id',
                'dpop_jkt',
                'abilities',
                'client_name',
                'client_platform',
                'client_version',
                'device_name',
                'expires_at',
                'confirmed_at',
                'confirmed_method',
                'created_at',
            ]);
        });

        Schema::table(AuthConfiguration::table('device_sessions'), function (Blueprint $table): void {
            $table->string('session_id')->nullable(false)->change();
        });
    }

    protected function constraintName(): string
    {
        return DB::getTablePrefix().AuthConfiguration::table('device_sessions').'_one_kind_check';
    }

    protected function isMySql(): bool
    {
        $connection = DB::connection();

        return $connection instanceof MySqlConnection && ! $connection->isMaria();
    }
};
