<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\Concerns\HasConfiguredIdentifier;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Laravel\Passkeys\Passkey as BasePasskey;

/**
 * @property string $uuid
 */
#[Hidden([
    'user_id',
    'credential',
])]
class Passkey extends BasePasskey
{
    use HasConfiguredIdentifier;

    public function getTable(): string
    {
        return $this->table ?? AuthConfig::table('passkeys');
    }
}
