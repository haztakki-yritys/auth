<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Laravel\Passkeys\Support\WebAuthn;
use Throwable;
use Webauthn\PublicKeyCredential;

class PasskeyCredential
{
    // The credential from navigator.credentials.create().
    /**
     * @return array<string, list<string>>
     */
    public static function registrationRules(): array
    {
        return [
            ...static::credentialRules(),
            'credential.response.clientDataJSON' => ['required', 'string'],
            'credential.response.attestationObject' => ['required', 'string'],
            'credential.response.authenticatorData' => ['sometimes', 'string'],
            'credential.response.publicKey' => ['sometimes', 'nullable', 'string'],
            'credential.response.publicKeyAlgorithm' => ['sometimes', 'integer'],
            'credential.response.transports' => ['sometimes', 'array'],
            'credential.response.transports.*' => ['string'],
        ];
    }

    // The credential from navigator.credentials.get().
    /**
     * @return array<string, list<string>>
     */
    public static function assertionRules(): array
    {
        return [
            ...static::credentialRules(),
            'credential.response.clientDataJSON' => ['required', 'string'],
            'credential.response.authenticatorData' => ['required', 'string'],
            'credential.response.signature' => ['required', 'string'],
            'credential.response.userHandle' => ['sometimes', 'nullable', 'string'],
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
            throw Errors::on('credential', 'haztakki-auth::passkeys.invalid_credential');
        }
    }

    // clientExtensionResults is left out, as an object of any keys would read as a list.
    /**
     * @return array<string, list<string>>
     */
    protected static function credentialRules(): array
    {
        return [
            'credential' => ['required', 'array'],
            'credential.id' => ['required', 'string'],
            'credential.rawId' => ['required', 'string'],
            'credential.type' => ['required', 'string', 'in:public-key'],
            'credential.authenticatorAttachment' => ['sometimes', 'nullable', 'string', 'in:platform,cross-platform'],
            'credential.response' => ['required', 'array'],
        ];
    }
}
