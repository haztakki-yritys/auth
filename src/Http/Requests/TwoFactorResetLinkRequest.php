<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

// The signed link carries the time, so its signature stands in for validation.
class TwoFactorResetLinkRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    /**
     * @return array<string, mixed>
     */
    public function rules(): array
    {
        return [];
    }

    public function requestedAt(): int
    {
        return $this->integer('requested');
    }
}
