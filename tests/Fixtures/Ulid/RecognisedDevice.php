<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests\Fixtures\Ulid;

use Haztakki\Auth\Models\Concerns\HasUlidKey;
use Haztakki\Auth\Models\RecognisedDevice as AuthRecognisedDevice;

class RecognisedDevice extends AuthRecognisedDevice
{
    use HasUlidKey;
}
