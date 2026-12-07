<?php

declare(strict_types=1);

namespace Haztakki\Auth\Rules;

use Closure;
use Haztakki\Auth\Services\RememberService;
use Illuminate\Contracts\Validation\ValidationRule;

readonly class RememberChoice implements ValidationRule
{
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! RememberService::isChoice($value)) {
            $fail('validation.in')->translate();
        }
    }
}
