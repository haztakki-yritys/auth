<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums\Concerns;

use Haztakki\Auth\Attributes\Subject;
use Illuminate\Support\Facades\Lang;

trait HasSubject
{
    use ReadsCaseAttributes;

    public function subject(): string
    {
        return Lang::get($this->caseAttribute(Subject::class)->text);
    }
}
