<?php

declare(strict_types=1);

namespace Haztakki\Auth\Testing;

/**
 * Bytes for FakePasskey to encode as a CBOR byte string rather than text.
 *
 * @internal
 */
readonly class CborBytes
{
    public function __construct(public string $bytes) {}
}
