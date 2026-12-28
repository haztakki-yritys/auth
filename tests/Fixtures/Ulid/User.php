<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests\Fixtures\Ulid;

use Haztakki\Auth\Models\Concerns\HasUlidKey;
use Haztakki\Auth\Tests\Fixtures\User as FixtureUser;
use Haztakki\Auth\Tests\Fixtures\UserFactory;
use Illuminate\Database\Eloquent\Attributes\UseFactory;

#[UseFactory(UserFactory::class)]
class User extends FixtureUser
{
    use HasUlidKey;

    protected $table = 'users';
}
