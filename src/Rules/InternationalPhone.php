<?php

declare(strict_types=1);

namespace Haztakki\Auth\Rules;

use Closure;
use Haztakki\Auth\AuthConfig;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Support\Facades\Lang;

readonly class InternationalPhone implements ValidationRule
{
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! is_string($value) || preg_match(AuthConfig::string('phone.pattern'), $value) !== 1) {
            $fail(Lang::get('Enter a phone number in international format, such as +358401234567.'));
        }
    }
}
