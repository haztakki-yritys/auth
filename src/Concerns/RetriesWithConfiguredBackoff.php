<?php

declare(strict_types=1);

namespace Haztakki\Auth\Concerns;

use Haztakki\Auth\AuthConfig;

/**
 * @internal
 */
trait RetriesWithConfiguredBackoff
{
    public int $tries = 3;

    /**
     * @return list<int>
     */
    public function backoff(): array
    {
        return AuthConfig::retryDelays();
    }
}
