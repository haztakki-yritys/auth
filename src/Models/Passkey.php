<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Database\Factories\PasskeyFactory;
use Haztakki\Auth\Models\Concerns\HasConfiguredIdentifier;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Attributes\UseFactory;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Laravel\Passkeys\Passkey as BasePasskey;

#[Hidden([
    'user_id',
    'credential',
])]
#[UseFactory(PasskeyFactory::class)]
class Passkey extends BasePasskey
{
    use HasConfiguredIdentifier;

    /**
     * @use HasFactory<PasskeyFactory>
     */
    use HasFactory;

    public function getTable(): string
    {
        return $this->table ?? AuthConfiguration::table('passkeys');
    }
}
