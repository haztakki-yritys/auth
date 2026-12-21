<?php

declare(strict_types=1);

namespace Haztakki\Auth\Testing;

use Haztakki\Auth\Support\Dpop;
use Haztakki\Auth\Support\PasskeyOptions;
use Illuminate\Support\Facades\Config;
use LogicException;
use OpenSSLAsymmetricKey;

/**
 * A passkey on a pretend authenticator. It answers the options Auth gives as a browser or
 * Android's Credential Manager would, signed with a real P-256 key, so a test goes
 * through every WebAuthn check. For tests.
 */
class FakePasskey
{
    protected OpenSSLAsymmetricKey $key;

    protected string $credentialId;

    protected string $x;

    protected string $y;

    protected ?string $userHandle = null;

    protected int $counter = 0;

    /**
     * @param  string|null  $origin  what the authenticator reports, such as an android:apk-key-hash: origin. Defaults to app.url
     */
    public function __construct(protected ?string $origin = null)
    {
        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'prime256v1',
        ]);

        $details = $key === false ? false : openssl_pkey_get_details($key);

        if ($key === false || ! is_array($details) || ! isset($details['ec']['x'], $details['ec']['y'])) {
            throw new LogicException('OpenSSL could not make a P-256 key.');
        }

        $this->key = $key;
        $this->credentialId = random_bytes(16);
        $this->x = str_pad($details['ec']['x'], 32, "\x00", STR_PAD_LEFT);
        $this->y = str_pad($details['ec']['y'], 32, "\x00", STR_PAD_LEFT);
    }

    public function id(): string
    {
        return Dpop::base64UrlEncode($this->credentialId);
    }

    /**
     * Makes the passkey, answering registration options.
     *
     * @param  PasskeyOptions|array<array-key, mixed>  $options
     * @return array<string, mixed>
     */
    public function register(PasskeyOptions|array $options): array
    {
        $options = $options instanceof PasskeyOptions ? $options->options : $options;
        $user = is_array($options['user'] ?? null) ? $options['user'] : [];
        $this->userHandle = is_string($user['id'] ?? null) ? $user['id'] : null;

        $clientData = $this->clientData('webauthn.create', $options);
        $authenticatorData = $this->authenticatorData($options, 0x45, $this->attestedCredential());

        return [
            'id' => $this->id(),
            'rawId' => $this->id(),
            'type' => 'public-key',
            'response' => [
                'clientDataJSON' => Dpop::base64UrlEncode($clientData),
                'attestationObject' => Dpop::base64UrlEncode($this->cbor([
                    'fmt' => 'none',
                    'attStmt' => [],
                    'authData' => new CborBytes($authenticatorData),
                ])),
                'transports' => ['internal'],
            ],
        ];
    }

    /**
     * Uses the passkey, answering sign-in or confirmation options.
     *
     * @param  PasskeyOptions|array<array-key, mixed>  $options
     * @return array<string, mixed>
     */
    public function use(PasskeyOptions|array $options): array
    {
        $options = $options instanceof PasskeyOptions ? $options->options : $options;

        $clientData = $this->clientData('webauthn.get', $options);
        $authenticatorData = $this->authenticatorData($options, 0x05, '', ++$this->counter);

        openssl_sign($authenticatorData.hash('sha256', $clientData, true), $signature, $this->key, OPENSSL_ALGO_SHA256);

        return [
            'id' => $this->id(),
            'rawId' => $this->id(),
            'type' => 'public-key',
            'response' => array_filter([
                'clientDataJSON' => Dpop::base64UrlEncode($clientData),
                'authenticatorData' => Dpop::base64UrlEncode($authenticatorData),
                'signature' => Dpop::base64UrlEncode((string) $signature),
                'userHandle' => $this->userHandle,
            ]),
        ];
    }

    /**
     * @param  array<array-key, mixed>  $options
     */
    protected function clientData(string $type, array $options): string
    {
        return (string) json_encode([
            'type' => $type,
            'challenge' => is_string($options['challenge'] ?? null) ? $options['challenge'] : '',
            'origin' => $this->origin ?? rtrim(Config::string('app.url'), '/'),
            'crossOrigin' => false,
        ], JSON_UNESCAPED_SLASHES);
    }

    /**
     * @param  array<array-key, mixed>  $options
     */
    protected function authenticatorData(array $options, int $flags, string $attestedCredential, int $counter = 0): string
    {
        $relyingParty = is_array($options['rp'] ?? null) ? ($options['rp']['id'] ?? null) : ($options['rpId'] ?? null);

        return hash('sha256', is_string($relyingParty) ? $relyingParty : '', true).pack('C', $flags).pack('N', $counter).$attestedCredential;
    }

    /**
     * An empty AAGUID, the credential ID, and the public key as COSE.
     */
    protected function attestedCredential(): string
    {
        return str_repeat("\x00", 16).pack('n', strlen($this->credentialId)).$this->credentialId.$this->cbor([
            1 => 2,
            3 => -7,
            -1 => 1,
            -2 => new CborBytes($this->x),
            -3 => new CborBytes($this->y),
        ]);
    }

    /**
     * Just enough CBOR for an attestation object and a COSE key.
     */
    protected function cbor(mixed $value): string
    {
        return match (true) {
            $value instanceof CborBytes => $this->cborHead(2, strlen($value->bytes)).$value->bytes,
            is_int($value) && $value >= 0 => $this->cborHead(0, $value),
            is_int($value) => $this->cborHead(1, -1 - $value),
            is_string($value) => $this->cborHead(3, strlen($value)).$value,
            is_array($value) => $this->cborHead(5, count($value)).implode('', array_map(
                fn (int|string $key, mixed $item): string => $this->cbor($key).$this->cbor($item),
                array_keys($value),
                $value,
            )),
            default => throw new LogicException('FakePasskey cannot encode this value as CBOR.'),
        };
    }

    protected function cborHead(int $type, int $length): string
    {
        return match (true) {
            $length < 24 => pack('C', ($type << 5) | $length),
            $length < 256 => pack('CC', ($type << 5) | 24, $length),
            default => pack('Cn', ($type << 5) | 25, $length),
        };
    }
}
