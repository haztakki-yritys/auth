<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests\Fixtures;

use Illuminate\Foundation\Auth\User as Authenticatable;

/**
 * Someone signed in on an application's default guard who isn't one of the package's users.
 */
class Player extends Authenticatable
{
    protected $guarded = [];
}
