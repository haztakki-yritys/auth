<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Laravel\Passkeys\Support\WebAuthn;
use Throwable;
use Webauthn\PublicKeyCredential;

/**
 * The response a browser or Credential Manager gives when a passkey is made or used.
 */
class PasskeyCredential
{
    /**
     * @return array<string, list<string>>
     */
    public static function rules(): array
    {
        return [
            'credential' => ['required', 'array'],
            'credential.id' => ['required', 'string'],
            'credential.rawId' => ['required', 'string'],
            'credential.type' => ['required', 'string', 'in:public-key'],
            'credential.response' => ['required', 'array'],
        ];
    }

    /**
     * @internal
     *
     * @param  array<array-key, mixed>  $credential
     */
    public static function parse(array $credential): PublicKeyCredential
    {
        try {
            return WebAuthn::fromJson(json_encode($credential, JSON_THROW_ON_ERROR), PublicKeyCredential::class);
        } catch (Throwable) {
            throw Errors::on('credential', 'Invalid credential format.');
        }
    }
}
