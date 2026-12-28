<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfig;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        if (! in_array(DB::getDriverName(), ['mysql', 'mariadb', 'pgsql'], true)) {
            return;
        }

        // A row is either a browser session or an application's token, never both and never neither.
        DB::statement(sprintf(
            'alter table %s add constraint %s check ((session_id is null) <> (token_hash is null))',
            DB::getQueryGrammar()->wrapTable(AuthConfig::table('device_sessions')),
            DB::getTablePrefix().AuthConfig::table('device_sessions').'_one_kind_check',
        ));
    }
};
