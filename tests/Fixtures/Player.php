<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests\Fixtures;

use Illuminate\Database\Eloquent\Attributes\Unguarded;
use Illuminate\Foundation\Auth\User as Authenticatable;

#[Unguarded]
class Player extends Authenticatable {}
