<?php

declare(strict_types=1);

namespace Haztakki\Auth\Models;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Database\Factories\PasskeyFactory;
use Haztakki\Auth\Models\Concerns\HasConfiguredIdentifier;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Laravel\Passkeys\Passkey as BasePasskey;

#[Hidden([
    'user_id',
    'credential',
])]
class Passkey extends BasePasskey
{
    use HasConfiguredIdentifier;

    /**
     * @use HasFactory<PasskeyFactory>
     */
    use HasFactory;

    public function getTable(): string
    {
        return $this->table ?? AuthConfig::table('passkeys');
    }

    // Laravel reads UseFactory from the class itself, never its parent, so an application's own version would have no factory.
    /**
     * @return PasskeyFactory
     */
    protected static function newFactory(): Factory
    {
        return static::getUseFactoryAttribute() ?? PasskeyFactory::new();
    }
}
