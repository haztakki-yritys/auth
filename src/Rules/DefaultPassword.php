<?php

declare(strict_types=1);

namespace Haztakki\Auth\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rules\Password;

readonly class DefaultPassword implements ValidationRule
{
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        $validator = Validator::make([
            $attribute => $value,
        ], [
            $attribute => [
                Password::defaults(),
            ],
        ]);

        foreach ($validator->errors()->all() as $message) {
            $fail($message);
        }
    }
}
