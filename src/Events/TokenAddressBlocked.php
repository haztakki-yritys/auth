<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Illuminate\Foundation\Events\Dispatchable;

/**
 * One address sent too many bad application tokens or DPoP proofs, and
 * its bad ones are now refused for $seconds. Fired once when the
 * block starts. No account is named, as a bad token belongs to
 * none. An IPv6 address is its /64, the block that's counted.
 */
class TokenAddressBlocked
{
    use Dispatchable;

    public function __construct(
        public string $address,
        public int $seconds,
    ) {}
}
