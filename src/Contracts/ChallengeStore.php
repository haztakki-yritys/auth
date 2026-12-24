<?php

declare(strict_types=1);

namespace Haztakki\Auth\Contracts;

use SensitiveParameter;

interface ChallengeStore
{
    /**
     * @param  array<string, scalar|null>  $state
     */
    public function start(array $state, int $expiresInSeconds): string;

    /**
     * @return array<string, scalar|null>|null
     */
    public function find(#[SensitiveParameter] string $challenge): ?array;

    public function failed(#[SensitiveParameter] string $challenge): int;

    // Only the first caller gets true, however many come at once.
    public function claim(#[SensitiveParameter] string $challenge): bool;

    public function forget(#[SensitiveParameter] string $challenge): void;
}
