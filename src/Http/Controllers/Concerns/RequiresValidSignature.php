<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Controllers\Concerns;

use Illuminate\Http\Request;
use Illuminate\Routing\Exceptions\InvalidSignatureException;

trait RequiresValidSignature
{
    protected function ensureValidSignature(Request $request): void
    {
        if (! $request->hasValidSignature()) {
            throw new InvalidSignatureException;
        }
    }
}
