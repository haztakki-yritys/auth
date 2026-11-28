<?php

declare(strict_types=1);

namespace Haztakki\Auth\Notifications\Messages;

use Illuminate\Contracts\Support\Htmlable;
use Stringable;

/**
 * A short list of labelled facts, such as when and where a sign-in
 * happened. It renders as a table in HTML and as lines in text.
 */
class MailDetails implements Htmlable, Stringable
{
    /**
     * @param  array<string, string>  $rows
     */
    public function __construct(public array $rows) {}

    public function __toString(): string
    {
        $lines = [];

        foreach ($this->rows as $label => $value) {
            $lines[] = $label . ': ' . $value;
        }

        return implode("\n", $lines);
    }

    public function toHtml(): string
    {
        $rows = '';

        foreach ($this->rows as $label => $value) {
            $rows .= '<tr><td style="padding: 4px 24px 4px 0; color: #71717a; white-space: nowrap; vertical-align: top;">' . e($label) . '</td><td style="padding: 4px 0;">' . e($value) . '</td></tr>';
        }

        return '<table role="presentation" style="margin: 0 0 16px; border-collapse: collapse;">' . $rows . '</table>';
    }
}
