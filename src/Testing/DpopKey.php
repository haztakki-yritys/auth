<?php

declare(strict_types=1);

namespace Haztakki\Auth\Testing;

use Haztakki\Auth\Support\Dpop;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use LogicException;
use OpenSSLAsymmetricKey;
use SensitiveParameter;

/**
 * A P-256 key that signs DPoP proofs, as an application's Keystore key would. For tests.
 */
class DpopKey
{
    protected OpenSSLAsymmetricKey $key;

    /**
     * @var array{kty: string, crv: string, x: string, y: string}
     */
    protected array $jwk;

    public function __construct()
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

        $this->jwk = [
            'kty' => 'EC',
            'crv' => 'P-256',
            'x' => Dpop::base64UrlEncode(str_pad($details['ec']['x'], 32, "\x00", STR_PAD_LEFT)),
            'y' => Dpop::base64UrlEncode(str_pad($details['ec']['y'], 32, "\x00", STR_PAD_LEFT)),
        ];
    }

    public static function rawSignature(string $der): string
    {
        $offset = 2;
        $raw = '';

        for ($i = 0; $i < 2; $i++) {
            $length = ord($der[$offset + 1]);
            $integer = substr($der, $offset + 2, $length);
            $raw .= str_pad(ltrim($integer, "\x00"), 32, "\x00", STR_PAD_LEFT);
            $offset += 2 + $length;
        }

        return $raw;
    }

    public function thumbprint(): string
    {
        return Dpop::thumbprint($this->jwk);
    }

    /**
     * @return array{kty: string, crv: string, x: string, y: string}
     */
    public function jwk(): array
    {
        return $this->jwk;
    }

    /**
     * A proof for one request. Pass the access token once there is one, and the server's nonce.
     *
     * @param  array<string, mixed>  $claims  added to, or replacing, the usual claims
     * @param  array<string, mixed>  $header  added to, or replacing, the usual header
     */
    public function proof(string $method, string $url, ?string $nonce = null, #[SensitiveParameter] ?string $accessToken = null, array $claims = [], array $header = [], ?int $issuedAt = null): string
    {
        $claims = array_filter([
            'jti' => (string) Str::uuid(),
            'htm' => strtoupper($method),
            'htu' => strtok($url, '?#'),
            'iat' => $issuedAt ?? Date::now()->getTimestamp(),
            'nonce' => $nonce ?? Dpop::nonce(),
            'ath' => $accessToken === null ? null : Dpop::accessTokenHash($accessToken),
            ...$claims,
        ], fn (mixed $value): bool => $value !== null);

        $header = [
            'typ' => 'dpop+jwt',
            'alg' => 'ES256',
            'jwk' => $this->jwk,
            ...$header,
        ];

        $signed = Dpop::base64UrlEncode((string) json_encode($header)).'.'.Dpop::base64UrlEncode((string) json_encode($claims));

        return $signed.'.'.Dpop::base64UrlEncode($this->sign($signed));
    }

    /**
     * Signs as ES256 does: r and s, 32 bytes each.
     */
    public function sign(string $data): string
    {
        openssl_sign($data, $der, $this->key, OPENSSL_ALGO_SHA256);

        return static::rawSignature((string) $der);
    }
}
