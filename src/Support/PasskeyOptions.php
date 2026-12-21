<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use SensitiveParameter;

/**
 * What an application needs to make or use a passkey: the options for Credential Manager,
 * and the challenge it sends back with the passkey's response to finish.
 */
readonly class PasskeyOptions
{
    /**
     * @param  array<array-key, mixed>  $options
     */
    public function __construct(
        #[SensitiveParameter] public string $challenge,
        public array $options,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'challenge' => '[hidden]',
            'options' => $this->options,
        ];
    }

    /**
     * The JSON an application gets back.
     *
     * @return array{challenge: string, options: array<array-key, mixed>}
     */
    public function toArray(): array
    {
        return [
            'challenge' => $this->challenge,
            'options' => $this->options,
        ];
    }
}
