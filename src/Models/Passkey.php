<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\Concerns\HasConfiguredIdentifier;
use Laravel\Passkeys\Passkey as BasePasskey;

/**
 * @property string $uuid
 * @property-read string|null $sqid
 */
class Passkey extends BasePasskey
{
    use HasConfiguredIdentifier;

    public function getTable(): string
    {
        return $this->table ?? AuthConfig::table('passkeys');
    }
}
