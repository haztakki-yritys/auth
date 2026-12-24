<?php

declare(strict_types=1);

namespace Haztakki\Auth\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

// The signed link carries the address, so its signature stands in for validation.
class ConfirmEmailChangeRequest extends FormRequest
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

    public function email(): string
    {
        return $this->string('email')->toString();
    }
}
