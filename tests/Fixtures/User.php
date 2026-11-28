<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests\Fixtures;

use Haztakki\Auth\Models\User as AuthUser;
use Illuminate\Database\Eloquent\Attributes\UseFactory;

#[UseFactory(UserFactory::class)]
class User extends AuthUser {}
