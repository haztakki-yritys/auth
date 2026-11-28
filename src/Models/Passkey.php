<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\Models\Concerns\HasSqids;
use Laravel\Passkeys\Passkey as BasePasskey;

/**
 * @property-read string|null $sqid
 */
class Passkey extends BasePasskey
{
    use HasSqids;
}
