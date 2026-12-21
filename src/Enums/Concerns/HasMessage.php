<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums\Concerns;

use Haztakki\Auth\Attributes\Message;
use Illuminate\Support\Facades\Lang;

trait HasMessage
{
    use ReadsCaseAttributes;

    /**
     * @param  array<string, string>  $replace
     */
    public function message(array $replace = [], ?string $locale = null): string
    {
        return Lang::get($this->caseAttribute(Message::class)->text, $replace, $locale);
    }
}
