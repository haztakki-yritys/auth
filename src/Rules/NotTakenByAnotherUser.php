<?php

declare(strict_types=1);

namespace Haztakki\Auth\Rules;

use Closure;
use Haztakki\Auth\AuthConfig;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Support\Facades\Auth;

/**
 * Pass only columns that hold confirmed values, such as "email" or "phone".
 * Counting "pending_email" or "pending_phone" would let anyone hold someone
 * else's address or number by leaving it pending on their own account.
 */
readonly class NotTakenByAnotherUser implements ValidationRule
{
    /**
     * @param  list<string>  $columns
     */
    public function __construct(
        protected array $columns,
    ) {}

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if ($this->isTaken($value)) {
            $fail('validation.unique')->translate();
        }
    }

    protected function isTaken(mixed $value): bool
    {
        return AuthConfig::userModel()::query()
            ->whereAny($this->columns, $this->normalised($value))
            ->whereKeyNot(Auth::id())
            ->exists();
    }

    /**
     * Email addresses are stored in lowercase, so one is compared
     * in lowercase too.
     */
    protected function normalised(mixed $value): mixed
    {
        return is_string($value) && in_array('email', $this->columns, true) ? AuthConfig::userModel()::normaliseEmail($value) : $value;
    }
}
