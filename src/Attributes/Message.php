<?php

declare(strict_types=1);

namespace Haztakki\Auth\Attributes;

use Attribute;

#[Attribute(Attribute::TARGET_CLASS_CONSTANT)]
readonly class Message
{
    public function __construct(
        public string $text,
    ) {}
}
