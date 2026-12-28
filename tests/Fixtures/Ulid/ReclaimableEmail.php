<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests\Fixtures\Ulid;

use Haztakki\Auth\Models\Concerns\HasUlidKey;
use Haztakki\Auth\Models\ReclaimableEmail as AuthReclaimableEmail;

class ReclaimableEmail extends AuthReclaimableEmail
{
    use HasUlidKey;
}
