<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use InvalidArgumentException;

/**
 * The WebAuthn origin an Android application's passkeys report: android:apk-key-hash:
 * then the SHA-256 of its signing certificate, base64url-encoded without padding.
 */
class AndroidOrigin
{
    public const string PREFIX = 'android:apk-key-hash:';

    /**
     * Takes a fingerprint as assetlinks.json and keytool write it, such as "AB:CD:…", with or without colons.
     */
    public static function fromFingerprint(string $fingerprint): string
    {
        $hex = str_replace([':', ' '], '', trim($fingerprint));

        if (preg_match('/\A[0-9A-Fa-f]{64}\z/', $hex) !== 1) {
            throw new InvalidArgumentException(sprintf('"%s" is not a SHA-256 certificate fingerprint. Give the 64 hexadecimal digits that assetlinks.json lists, colons allowed.', $fingerprint));
        }

        return self::PREFIX.Dpop::base64UrlEncode((string) hex2bin($hex));
    }

    /**
     * @param  array<array-key, mixed>  $fingerprints
     * @return list<string>
     */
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
