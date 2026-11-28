<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums\Concerns;

use Haztakki\Auth\Attributes\Subject;
use Illuminate\Support\Facades\Lang;

trait HasSubject
{
    use ReadsCaseAttributes;

    /**
     * @param  array<string, string>  $replace
     */
    public function subject(array $replace = []): string
    {
        return Lang::get($this->caseAttribute(Subject::class)->text, $replace);
    }
}
