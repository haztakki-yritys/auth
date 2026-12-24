<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use InvalidArgumentException;

// An Android application's passkeys report this prefix and the SHA-256
// of its signing certificate, base64url-encoded and without padding.
class AndroidOrigin
{
    public static function prefix(): string
    {
        return 'android:apk-key-hash:';
    }

    // A fingerprint comes as assetlinks.json and keytool write it, with or without colons.
    public static function fromFingerprint(string $fingerprint): string
    {
        $hex = str_replace([':', ' '], '', trim($fingerprint));

        if (preg_match('/\A[0-9A-Fa-f]{64}\z/', $hex) !== 1) {
            throw new InvalidArgumentException(sprintf('"%s" is not a SHA-256 certificate fingerprint. Give the 64 hexadecimal digits that assetlinks.json lists, colons allowed.', $fingerprint));
        }

        return static::prefix().Dpop::base64UrlEncode((string) hex2bin($hex));
    }

    /**
     * @param  array<array-key, mixed>  $fingerprints
     * @return list<string>
     */
    // A fingerprint comes as assetlinks.json and keytool write it, with or without colons.
    public static function fromFingerprints(array $fingerprints): array
    {
        $origins = [];

        foreach ($fingerprints as $fingerprint) {
            if (is_string($fingerprint) && trim($fingerprint) !== '') {
                $origins[] = static::fromFingerprint($fingerprint);
            }
        }

        return array_values(array_unique($origins));
    }
}
