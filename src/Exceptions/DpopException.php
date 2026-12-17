<?php

declare(strict_types=1);

namespace Haztakki\Auth\Exceptions;

use Haztakki\Auth\Support\Dpop;
use Haztakki\Auth\Support\TokenKeys;
use Illuminate\Contracts\Debug\ShouldntReport;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Response;
use RuntimeException;

/**
 * A sign-in step whose DPoP proof is missing or wrong. Answered with a 400 the application can act on.
 */
// Anyone can send a bad proof, so it's an answer for the application, never an error for the logs.
class DpopException extends RuntimeException implements ShouldntReport
{
    /**
     * @param  array<string, string>  $headers
     */
    public function __construct(string $message, public readonly string $error, public readonly array $headers = [])
    {
        parent::__construct($message);
    }

    public static function required(): self
    {
        return new self(Lang::get('This application must sign its requests with its key (DPoP).'), 'invalid_dpop_proof', [
            'WWW-Authenticate' => 'DPoP algs="ES256"',
        ]);
    }

    public static function invalid(string $reason): self
    {
        return new self(Lang::get('The DPoP proof is not valid.'), 'invalid_dpop_proof', [
            'WWW-Authenticate' => sprintf('DPoP algs="ES256", error="invalid_dpop_proof", error_description="%s"', $reason),
        ]);
    }

    public static function useNonce(string $nonce): self
    {
        return new self(Lang::get('Sign the request again with the server\'s nonce.'), 'use_dpop_nonce', [
            'WWW-Authenticate' => 'DPoP algs="ES256", error="use_dpop_nonce", error_description="Use the nonce in the DPoP-Nonce header"',
            'DPoP-Nonce' => $nonce,
        ]);
    }

    public static function keyChanged(): self
    {
        return new self(Lang::get('This sign-in was started with another key. Please sign in again.'), 'invalid_dpop_proof', [
            'WWW-Authenticate' => 'DPoP algs="ES256", error="invalid_dpop_proof", error_description="The key does not match"',
        ]);
    }

    public function render(): JsonResponse
    {
        $headers = $this->headers;

        // Every answer carries a nonce, so the application's next attempt needs no extra round trip.
        if (! isset($headers['DPoP-Nonce']) && TokenKeys::isConfigured()) {
            $headers['DPoP-Nonce'] = Dpop::nonce();
        }

        return Response::json([
            'message' => $this->getMessage(),
            'code' => $this->error,
            'error' => $this->error,
        ], 400, [...$headers, 'Cache-Control' => 'no-store']);
    }
}
