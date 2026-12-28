<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests\Fixtures\Ulid;

use Haztakki\Auth\Models\Concerns\HasUlidKey;
use Haztakki\Auth\Models\SocialAccount as AuthSocialAccount;

class SocialAccount extends AuthSocialAccount
{
    use HasUlidKey;
}
