<?php

declare(strict_types=1);

use Haztakki\Auth\Exceptions\DpopException;
use Haztakki\Auth\Support\Dpop;
use Haztakki\Auth\Testing\DpopKey;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;

// RFC 9449, section 4.1.
function rfcProof(): string
{
    return 'eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JEQSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIjoiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwiaWF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg';
}

function proofRequest(string $proof, string $method = 'GET', string $url = 'https://example.test/api/me'): Request
{
    $request = Request::create($url, $method);

    $request->headers->set('DPoP', $proof);

    return $request;
}

function encodedPart(array $value): string
{
    return Dpop::base64UrlEncode((string) json_encode($value));
}

function craftedProof(DpopKey $key, array $header, array $claims): string
{
    $signed = encodedPart($header).'.'.encodedPart($claims);

    return $signed.'.'.Dpop::base64UrlEncode($key->sign($signed));
}

function usualClaims(array $overrides = []): array
{
    return [
        'jti' => (string) Str::uuid(),
        'htm' => 'GET',
        'htu' => 'https://example.test/api/me',
        'iat' => Date::now()->getTimestamp(),
        'nonce' => Dpop::nonce(),
        ...$overrides,
    ];
}

it('accepts the example proof from RFC 9449, with the RFC\'s thumbprint', function (): void {
    [$header, $claims, $signature] = explode('.', rfcProof());

    $dpop = new ReflectionClass(Dpop::class);

    $jwk = $dpop->getMethod('checkHeader')->invoke(null, $dpop->getMethod('decodeJson')->invoke(null, $header));

    $dpop->getMethod('checkSignature')->invoke(null, $header.'.'.$claims, Dpop::base64UrlDecode($signature), $jwk);

    expect(Dpop::thumbprint($jwk))->toBe('0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I');

    $tampered = $header.'.'.encodedPart(['jti' => '-BwC3ESc6acc2lTc', 'htm' => 'GET', 'htu' => 'https://server.example.com/token', 'iat' => 1562262616]);

    expect(fn (): mixed => $dpop->getMethod('checkSignature')->invoke(null, $tampered, Dpop::base64UrlDecode($signature), $jwk))->toThrow(DpopException::class);
});

it('asks for a nonce when given the RFC\'s proof, made without one', function (): void {
    Date::setTestNow(Date::createFromTimestamp(1562262616));

    try {
        Dpop::verify(proofRequest(rfcProof(), 'POST', 'https://server.example.com/token'));

        $this->fail('The proof was accepted without a nonce.');
    } catch (DpopException $exception) {
        expect($exception->error)
            ->toBe('use_dpop_nonce')
            ->and($exception->headers)
            ->toHaveKey('DPoP-Nonce');
    }
});

it('gives a good proof\'s key thumbprint', function (): void {
    $key = new DpopKey;

    expect(Dpop::verify(proofRequest($key->proof('GET', 'https://example.test/api/me'))))->toBe($key->thumbprint());
});

it('compares the URL without its query, fragment, or default port, and ignoring case in the host', function (string $htu): void {
    $key = new DpopKey;

    $request = Request::create('https://example.test/api/me?page=2', 'GET');

    $request->headers->set('DPoP', craftedProof($key, ['typ' => 'dpop+jwt', 'alg' => 'ES256', 'jwk' => $key->jwk()], usualClaims(['htu' => $htu])));

    expect(Dpop::verify($request))->toBe($key->thumbprint());
})
    ->with([
        'https://example.test/api/me',
        'https://EXAMPLE.test/api/me',
        'https://example.test:443/api/me',
        'https://example.test/api/me?other=1',
        'https://example.test/api/me#part',
    ]);

it('refuses a proof for another path, scheme, host, or port', function (string $htu): void {
    $key = new DpopKey;

    Dpop::verify(proofRequest(craftedProof($key, ['typ' => 'dpop+jwt', 'alg' => 'ES256', 'jwk' => $key->jwk()], usualClaims(['htu' => $htu]))));
})
    ->throws(DpopException::class)
    ->with([
        'https://example.test/api/me/',
        'https://example.test/API/me',
        'http://example.test/api/me',
        'https://other.test/api/me',
        'https://example.test:8443/api/me',
        'https://user@example.test/api/me',
        '/api/me',
    ]);

it('refuses a header of any other shape', function (Closure $header): void {
    $key = new DpopKey;

    Dpop::verify(proofRequest(craftedProof($key, $header($key), usualClaims())));
})
    ->throws(DpopException::class)
    ->with([
        'alg none' => fn (DpopKey $key): array => ['typ' => 'dpop+jwt', 'alg' => 'none', 'jwk' => $key->jwk()],
        'alg HS256' => fn (DpopKey $key): array => ['typ' => 'dpop+jwt', 'alg' => 'HS256', 'jwk' => $key->jwk()],
        'alg RS256' => fn (DpopKey $key): array => ['typ' => 'dpop+jwt', 'alg' => 'RS256', 'jwk' => $key->jwk()],
        'alg lowercase' => fn (DpopKey $key): array => ['typ' => 'dpop+jwt', 'alg' => 'es256', 'jwk' => $key->jwk()],
        'typ JWT' => fn (DpopKey $key): array => ['typ' => 'JWT', 'alg' => 'ES256', 'jwk' => $key->jwk()],
        'no typ' => fn (DpopKey $key): array => ['alg' => 'ES256', 'jwk' => $key->jwk()],
        'no jwk' => fn (DpopKey $key): array => ['typ' => 'dpop+jwt', 'alg' => 'ES256'],
        'a kid' => fn (DpopKey $key): array => ['typ' => 'dpop+jwt', 'alg' => 'ES256', 'jwk' => $key->jwk(), 'kid' => '1'],
        'a jku' => fn (DpopKey $key): array => ['typ' => 'dpop+jwt', 'alg' => 'ES256', 'jwk' => $key->jwk(), 'jku' => 'https://evil.test/keys'],
        'a private key' => fn (DpopKey $key): array => ['typ' => 'dpop+jwt', 'alg' => 'ES256', 'jwk' => [...$key->jwk(), 'd' => 'secret']],
        'another curve' => fn (DpopKey $key): array => ['typ' => 'dpop+jwt', 'alg' => 'ES256', 'jwk' => [...$key->jwk(), 'crv' => 'P-384']],
        'an RSA key' => fn (DpopKey $key): array => ['typ' => 'dpop+jwt', 'alg' => 'ES256', 'jwk' => ['kty' => 'RSA', 'n' => 'abc', 'e' => 'AQAB']],
        'a short coordinate' => fn (DpopKey $key): array => ['typ' => 'dpop+jwt', 'alg' => 'ES256', 'jwk' => [...$key->jwk(), 'x' => 'AAAA']],
        'a point off the curve' => fn (DpopKey $key): array => ['typ' => 'dpop+jwt', 'alg' => 'ES256', 'jwk' => [...$key->jwk(), 'y' => Dpop::base64UrlEncode(str_repeat("\x01", 32))]],
        'a list' => fn (DpopKey $key): array => ['dpop+jwt', 'ES256'],
    ]);

it('refuses a proof signed by a key other than the one in its header', function (): void {
    $key = new DpopKey;

    Dpop::verify(proofRequest(craftedProof(new DpopKey, ['typ' => 'dpop+jwt', 'alg' => 'ES256', 'jwk' => $key->jwk()], usualClaims())));
})
    ->throws(DpopException::class, 'not valid');

it('refuses a signature that is the wrong length, all zeros, or has r or s of zero', function (Closure $signature): void {
    $key = new DpopKey;

    $signed = encodedPart(['typ' => 'dpop+jwt', 'alg' => 'ES256', 'jwk' => $key->jwk()]).'.'.encodedPart(usualClaims());

    $good = $key->sign($signed);

    Dpop::verify(proofRequest($signed.'.'.Dpop::base64UrlEncode($signature($good))));
})
    ->throws(DpopException::class)
    ->with([
        'empty' => fn (string $good): string => '',
        'too short' => fn (string $good): string => substr($good, 0, 63),
        'too long' => fn (string $good): string => $good."\x00",
        'zeros' => fn (string $good): string => str_repeat("\x00", 64),
        'r zero' => fn (string $good): string => str_repeat("\x00", 32).substr($good, 32),
        's zero' => fn (string $good): string => substr($good, 0, 32).str_repeat("\x00", 32),
        'r and s swapped' => fn (string $good): string => substr($good, 32).substr($good, 0, 32),
        'DER instead of raw' => fn (string $good): string => "\x30\x44\x02\x20".substr($good, 0, 32)."\x02\x20".substr($good, 32),
    ]);

it('refuses claims that are missing or of the wrong kind', function (array $claims): void {
    $key = new DpopKey;

    Dpop::verify(proofRequest(craftedProof($key, ['typ' => 'dpop+jwt', 'alg' => 'ES256', 'jwk' => $key->jwk()], usualClaims($claims))));
})
    ->throws(DpopException::class)
    ->with([
        'no jti' => [['jti' => null]],
        'a long jti' => [['jti' => str_repeat('j', 129)]],
        'a number jti' => [['jti' => 12]],
        'lowercase htm' => [['htm' => 'get']],
        'iat as a string' => [['iat' => (string) time()]],
        'no iat' => [['iat' => null]],
        'ath without a token' => [['ath' => 'abc']],
        'a nonce made up' => [['nonce' => 'made-up']],
        'no nonce' => [['nonce' => null]],
    ]);

it('only accepts a proof that is one compact JWS, of a sane size', function (Closure $request): void {
    Dpop::verify($request());
})
    ->throws(DpopException::class)
    ->with([
        'two headers' => fn (): Request => tap(Request::create('https://example.test/api/me'), function (Request $request): void {
            $key = new DpopKey;

            $request->headers->set('DPoP', [$key->proof('GET', 'https://example.test/api/me'), $key->proof('GET', 'https://example.test/api/me')]);
        }),
        'not a JWS' => fn (): Request => proofRequest('not-a-jws'),
        'padded base64' => fn (): Request => proofRequest('eyJ0eXAiOiJkcG9wK2p3dCJ9==.e30.AA'),
        'huge' => fn (): Request => proofRequest(str_repeat('a', 5000).'.b.c'),
        'empty' => fn (): Request => proofRequest(''),
    ]);

it('changes the nonce with time and keeps the last one good', function (): void {
    Date::setTestNow(Date::createFromTimestamp(1_800_000_000));

    $nonce = Dpop::nonce();

    expect(Dpop::nonce())->toBe($nonce);

    Date::setTestNow(Date::createFromTimestamp(1_800_000_300));

    expect(Dpop::nonce())->not->toBe($nonce);
});

it('keys the nonce by the token key, so it can\'t be made without it', function (): void {
    $nonce = Dpop::nonce();

    Config::set(['haztakki-auth.tokens.key' => 'base64:'.base64_encode(random_bytes(32))]);

    expect(Dpop::nonce())->not->toBe($nonce);
});
