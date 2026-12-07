<?php

declare(strict_types=1);

namespace Haztakki\Auth\Rules;

use Closure;
use Haztakki\Auth\Support\PhoneNumber;
use Illuminate\Contracts\Validation\ValidationRule;

readonly class InternationalPhone implements ValidationRule
{
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! PhoneNumber::isValid($value)) {
            $fail('Enter a phone number in international format, such as +358401234567.')->translate();
        }
    }
}
