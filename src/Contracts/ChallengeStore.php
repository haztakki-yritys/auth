<?php

declare(strict_types=1);

namespace Haztakki\Auth\Contracts;

use SensitiveParameter;

/**
 * Where an application's part-way sign-in is kept between its steps.
 */
interface ChallengeStore
{
    /**
     * Keeps the challenge and returns the secret the application sends back to continue it.
     *
     * @param  array<string, scalar|null>  $data
     */
    public function start(array $data, int $expiresInSeconds): string;

    /**
     * @return array<string, scalar|null>|null
     */
    public function find(#[SensitiveParameter] string $challenge): ?array;

    /**
     * Counts a wrong answer and returns how many there have been.
     */
    public function failed(#[SensitiveParameter] string $challenge): int;

    /**
     * Claims the challenge for finishing. Only the first caller gets true, however many come at once.
     */
    public function claim(#[SensitiveParameter] string $challenge): bool;

    public function forget(#[SensitiveParameter] string $challenge): void;
}
