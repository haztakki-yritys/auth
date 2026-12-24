<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Enums\TokenKeyUse;
use Haztakki\Auth\Exceptions\DpopException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Date;
use JsonException;
use OpenSSLAsymmetricKey;
use SensitiveParameter;

// Deliberately not a general JOSE library. The only algorithm is
// ES256, the header has a fixed shape, and the key comes from
// the proof itself, so it leaves no algorithm to confuse.
/**
 * @internal
 */
class Dpop
{
    public static function thumbprintFor(Request $request): ?string
    {
        if ($request->attributes->has(static::thumbprintAttribute())) {
            $thumbprint = $request->attributes->get(static::thumbprintAttribute());

            return is_string($thumbprint) ? $thumbprint : null;
        }

        $thumbprint = static::hasProof($request) ? static::verify($request) : null;

        $request->attributes->set(static::thumbprintAttribute(), $thumbprint);

        return $thumbprint;
    }

    public static function hasProof(Request $request): bool
    {
        return $request->headers->has('DPoP');
    }

    /**
     * @throws DpopException
     */
    public static function verify(Request $request, #[SensitiveParameter] ?string $accessToken = null): string
    {
        // A proof can be checked by several guards in one request. The replay check would
        // refuse it the second time, so each answer is kept for the rest of the request.
        $key = hash('sha256', implode("\n", [...$request->headers->all('dpop'), $accessToken ?? '']));

        $verified = $request->attributes->get(static::verifiedAttribute());

        $verified = is_array($verified) ? $verified : [];

        if (! array_key_exists($key, $verified)) {
            try {
                $verified[$key] = static::verifyProof($request, $accessToken);
            } catch (DpopException $exception) {
                $verified[$key] = $exception;
            }

            $request->attributes->set(static::verifiedAttribute(), $verified);
        }

        if ($verified[$key] instanceof DpopException) {
            throw $verified[$key];
        }

        return $verified[$key];
    }

    // Nonces need no storage, as each is a time step and its MAC.
    public static function nonce(): string
    {
        return static::nonceFor(static::currentStep());
    }

    /**
     * @param  array{kty: string, crv: string, x: string, y: string}  $jwk
     */
    public static function thumbprint(array $jwk): string
    {
        $canonical = sprintf('{"crv":"%s","kty":"%s","x":"%s","y":"%s"}', $jwk['crv'], $jwk['kty'], $jwk['x'], $jwk['y']);

        return static::base64UrlEncode(hash('sha256', $canonical, true));
    }

    public static function accessTokenHash(#[SensitiveParameter] string $accessToken): string
    {
        return static::base64UrlEncode(hash('sha256', $accessToken, true));
    }

    public static function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $value): string
    {
        if (preg_match('/^[A-Za-z0-9_-]*$/', $value) !== 1 || strlen($value) % 4 === 1) {
            throw DpopException::invalid('Bad base64url');
        }

        $decoded = base64_decode(strtr($value, '-_', '+/').str_repeat('=', (4 - strlen($value) % 4) % 4), true);

        if ($decoded === false || static::base64UrlEncode($decoded) !== $value) {
            throw DpopException::invalid('Bad base64url');
        }

        return $decoded;
    }

    // A proof's "htu" names the URL with no query, no fragment, and no default port.
    public static function requestUri(Request $request): string
    {
        return static::normaliseUri($request->getSchemeAndHttpHost().$request->getBaseUrl().$request->getPathInfo()) ?? '';
    }

    /**
     * @throws DpopException
     */
    protected static function verifyProof(Request $request, #[SensitiveParameter] ?string $accessToken): string
    {
        $proofs = $request->headers->all('dpop');

        if (count($proofs) !== 1 || ! is_string($proofs[0])) {
            throw DpopException::invalid('Send exactly one DPoP header');
        }

        $proof = $proofs[0];

        if (strlen($proof) > static::maxProofBytes() || preg_match('/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/', $proof) !== 1) {
            throw DpopException::invalid('The proof is not a compact JWS');
        }

        [$encodedHeader, $encodedClaims, $encodedSignature] = explode('.', $proof);

        $header = static::decodeJson($encodedHeader);

        $claims = static::decodeJson($encodedClaims);

        $jwk = static::checkHeader($header);

        // The nonce is public and cheap to check, so a stale proof is turned away before the costly signature check.
        static::checkNonce($claims);

        static::checkSignature($encodedHeader.'.'.$encodedClaims, static::base64UrlDecode($encodedSignature), $jwk);

        $thumbprint = static::thumbprint($jwk);

        static::checkClaims($claims, $request, $accessToken);

        static::checkReplay($thumbprint, $claims);

        $request->attributes->set(static::thumbprintAttribute(), $thumbprint);

        return $thumbprint;
    }

    /**
     * @return array<string, mixed>
     */
    protected static function decodeJson(string $encoded): array
    {
        try {
            $decoded = json_decode(static::base64UrlDecode($encoded), true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw DpopException::invalid('Bad JSON');
        }

        if (! is_array($decoded) || array_is_list($decoded)) {
            throw DpopException::invalid('Not a JSON object');
        }

        return $decoded;
    }

    /**
     * @param  array<string, mixed>  $header
     * @return array{kty: string, crv: string, x: string, y: string}
     */
    protected static function checkHeader(array $header): array
    {
        $keys = array_keys($header);

        sort($keys);

        if ($keys !== ['alg', 'jwk', 'typ'] || $header['typ'] !== 'dpop+jwt' || $header['alg'] !== 'ES256') {
            throw DpopException::invalid('The header must be exactly typ dpop+jwt, alg ES256, and jwk');
        }

        $jwk = $header['jwk'];

        if (! is_array($jwk)) {
            throw DpopException::invalid('Bad jwk');
        }

        $jwkKeys = array_keys($jwk);

        sort($jwkKeys);

        if ($jwkKeys !== ['crv', 'kty', 'x', 'y'] || $jwk['kty'] !== 'EC' || $jwk['crv'] !== 'P-256' || ! is_string($jwk['x']) || ! is_string($jwk['y'])) {
            throw DpopException::invalid('The jwk must be a public P-256 key with only kty, crv, x, and y');
        }

        if (strlen(static::base64UrlDecode($jwk['x'])) !== 32 || strlen(static::base64UrlDecode($jwk['y'])) !== 32) {
            throw DpopException::invalid('Bad key coordinates');
        }

        return [
            'kty' => 'EC',
            'crv' => 'P-256',
            'x' => $jwk['x'],
            'y' => $jwk['y'],
        ];
    }

    /**
     * @param  array{kty: string, crv: string, x: string, y: string}  $jwk
     */
    protected static function checkSignature(string $signed, string $signature, array $jwk): void
    {
        if (strlen($signature) !== 64) {
            throw DpopException::invalid('An ES256 signature is 64 bytes');
        }

        $key = static::publicKey($jwk);

        $der = static::derSignature($signature);

        if ($der === null || openssl_verify($signed, $der, $key, OPENSSL_ALGO_SHA256) !== 1) {
            throw DpopException::invalid('Bad signature');
        }
    }

    /**
     * @param  array{kty: string, crv: string, x: string, y: string}  $jwk
     */
    protected static function publicKey(array $jwk): OpenSSLAsymmetricKey
    {
        $der = hex2bin(static::p256SpkiPrefix())."\x04".static::base64UrlDecode($jwk['x']).static::base64UrlDecode($jwk['y']);

        $pem = "-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode($der), 64, "\n")."-----END PUBLIC KEY-----\n";

        // OpenSSL refuses a point that is not on the curve.
        $key = openssl_pkey_get_public($pem);

        while (openssl_error_string() !== false) {
            // Clear OpenSSL's error queue, so one bad key can't confuse a later check.
        }

        if ($key === false) {
            throw DpopException::invalid('The key is not a point on P-256');
        }

        $details = openssl_pkey_get_details($key);

        if (! is_array($details) || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_EC || ($details['ec']['curve_name'] ?? null) !== 'prime256v1') {
            throw DpopException::invalid('The key is not P-256');
        }

        return $key;
    }

    // A JWS signature holds r and s in 32 bytes each, but OpenSSL expects DER.
    protected static function derSignature(string $signature): ?string
    {
        $parts = [];

        foreach (str_split($signature, 32) as $integer) {
            $integer = ltrim($integer, "\x00");

            if ($integer === '') {
                return null;
            }

            if (ord($integer[0]) > 0x7F) {
                $integer = "\x00".$integer;
            }

            $parts[] = "\x02".chr(strlen($integer) & 0xFF).$integer;
        }

        $sequence = implode('', $parts);

        return "\x30".chr(strlen($sequence) & 0xFF).$sequence;
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    protected static function checkClaims(array $claims, Request $request, #[SensitiveParameter] ?string $accessToken): void
    {
        $jti = $claims['jti'] ?? null;

        if (! is_string($jti) || $jti === '' || strlen($jti) > static::maxJtiLength()) {
            throw DpopException::invalid('Bad jti');
        }

        if (($claims['htm'] ?? null) !== $request->getMethod()) {
            throw DpopException::invalid('htm does not match the request method');
        }

        $htu = $claims['htu'] ?? null;

        if (! is_string($htu) || static::normaliseUri($htu) !== static::requestUri($request)) {
            throw DpopException::invalid('htu does not match the request URL');
        }

        $iat = $claims['iat'] ?? null;

        $now = Date::now()->getTimestamp();

        if (! is_int($iat) || $iat > $now + static::clockSkewInSeconds() || $iat < $now - static::proofLifetime()) {
            throw DpopException::invalid('iat is too old or in the future');
        }

        $ath = $claims['ath'] ?? null;

        if ($accessToken === null) {
            if (array_key_exists('ath', $claims)) {
                throw DpopException::invalid('ath without an access token');
            }

            return;
        }

        if (! is_string($ath) || ! hash_equals(static::accessTokenHash($accessToken), $ath)) {
            throw DpopException::invalid('ath does not match the access token');
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    protected static function checkNonce(array $claims): void
    {
        $nonce = $claims['nonce'] ?? null;

        $step = static::currentStep();

        if (! is_string($nonce) || (! hash_equals(static::nonceFor($step), $nonce) && ! hash_equals(static::nonceFor($step - 1), $nonce))) {
            throw DpopException::useNonce(static::nonce());
        }
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    protected static function checkReplay(string $thumbprint, array $claims): void
    {
        $key = AuthConfiguration::string('tokens.cache_prefix').'.dpop-jti.'.hash('sha256', $thumbprint.'|'.(string) $claims['jti']);

        // A proof lives until its iat is out of the window, plus the skew allowed for clocks that run ahead.
        if (! Cache::add($key, true, static::proofLifetime() + static::clockSkewInSeconds() * 2)) {
            throw DpopException::invalid('This proof was already used');
        }
    }

    protected static function nonceFor(int $step): string
    {
        $packed = pack('J', $step);

        $mac = substr(hash_hmac('sha256', $packed, TokenKeys::derive(TokenKeys::current(), TokenKeyUse::DpopNonces), true), 0, 16);

        return static::base64UrlEncode($packed.$mac);
    }

    protected static function thumbprintAttribute(): string
    {
        return 'haztakki-auth.dpop.jkt';
    }

    protected static function verifiedAttribute(): string
    {
        return 'haztakki-auth.dpop.verified';
    }

    protected static function maxProofBytes(): int
    {
        return 4096;
    }

    protected static function maxJtiLength(): int
    {
        return 128;
    }

    protected static function clockSkewInSeconds(): int
    {
        return 60;
    }

    protected static function minimumLifetimeInSeconds(): int
    {
        return 30;
    }

    // SubjectPublicKeyInfo for an uncompressed P-256 point, up to the point itself.
    protected static function p256SpkiPrefix(): string
    {
        return '3059301306072a8648ce3d020106082a8648ce3d030107034200';
    }

    protected static function currentStep(): int
    {
        return intdiv(Date::now()->getTimestamp(), max(static::minimumLifetimeInSeconds(), AuthConfiguration::integer('tokens.dpop_nonce_lifetime_in_seconds')));
    }

    protected static function proofLifetime(): int
    {
        return max(static::minimumLifetimeInSeconds(), AuthConfiguration::integer('tokens.dpop_proof_lifetime_in_seconds'));
    }

    protected static function normaliseUri(string $uri): ?string
    {
        $parts = parse_url($uri);

        if (! is_array($parts) || ! isset($parts['scheme'], $parts['host']) || isset($parts['user']) || isset($parts['pass'])) {
            return null;
        }

        $scheme = strtolower($parts['scheme']);

        $port = $parts['port'] ?? null;

        if (($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80)) {
            $port = null;
        }

        return $scheme.'://'.strtolower($parts['host']).($port === null ? '' : ':'.$port).(($parts['path'] ?? '') === '' ? '/' : $parts['path']);
    }
}
