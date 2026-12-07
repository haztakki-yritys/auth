<?php

declare(strict_types=1);

namespace Haztakki\Auth\Events;

use Haztakki\Auth\Models\User;

interface SecurityActivity
{
    public function user(): User;

    public function type(): string;

    /**
     * @return array<string, scalar|list<string>|null>
     */
    public function details(): array;
}
