<?php

declare(strict_types=1);

namespace Haztakki\Auth\Enums\Concerns;

use Illuminate\Support\Str;
use LogicException;
use ReflectionEnumUnitCase;

trait ReadsCaseAttributes
{
    /**
     * @template TAttribute of object
     *
     * @param  class-string<TAttribute>  $attribute
     * @return TAttribute
     */
    protected function caseAttribute(string $attribute): object
    {
        $attributes = (new ReflectionEnumUnitCase($this, $this->name))->getAttributes($attribute);

        if (! isset($attributes[0])) {
            throw new LogicException(sprintf('[%s::%s] has no #[%s] attribute.', static::class, $this->name, Str::afterLast($attribute, '\\')));
        }

        return $attributes[0]->newInstance();
    }
}
