<?php

declare(strict_types=1);

namespace Haztakki\Auth\Social;

readonly class SocialIdentity
{
    public function __construct(
        public string $provider,
        public string $id,
        public ?string $email = null,
        public bool $emailVerified = false,
        public ?string $name = null,
        public ?string $avatar = null,
    ) {}
}
