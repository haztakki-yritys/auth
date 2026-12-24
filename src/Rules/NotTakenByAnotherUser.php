<?php

declare(strict_types=1);

namespace Haztakki\Auth\Rules;

use Closure;
use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Support\CurrentGuard;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Database\Eloquent\Builder;

readonly class NotTakenByAnotherUser implements ValidationRule
{
    /**
     * @param  list<string>  $columns
     */
    public function __construct(
        protected array $columns,
        protected ?User $ignore = null,
        protected bool $ignoreSignedInUser = true,
    ) {}

    /**
     * @param  list<string>  $columns
     */
    public static function ignoringNobody(array $columns): self
    {
        return new self($columns, ignoreSignedInUser: false);
    }

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        $taken = is_scalar($value) && (string) $value !== '' ? $this->takenColumn((string) $value) : null;

        match ($taken) {
            null => null,
            'email' => $fail('haztakki-auth::profile.email_taken')->translate(),
            'phone' => $fail('haztakki-auth::profile.phone_taken')->translate(),
            default => $fail('validation.unique')->translate(),
        };
    }

    protected function takenColumn(string $value): ?string
    {
        $ignored = $this->ignoredKey();

        $model = AuthConfiguration::userModel();

        if (in_array('email', $this->columns, true) && $model::emailIsInUse($value, $ignored)) {
            return 'email';
        }

        foreach (array_diff($this->columns, ['email']) as $column) {
            $taken = $model::query()
                ->where($column, $value)
                ->when($ignored !== null, fn (Builder $query): Builder => $query->whereKeyNot($ignored))
                ->exists();

            if ($taken) {
                return $column;
            }
        }

        return null;
    }

    protected function ignoredKey(): mixed
    {
        if ($this->ignore instanceof User) {
            return $this->ignore->getKey();
        }

        return $this->ignoreSignedInUser ? CurrentGuard::user()?->getKey() : null;
    }
}
