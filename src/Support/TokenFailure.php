<?php

declare(strict_types=1);

namespace Haztakki\Auth\Support;

use Haztakki\Auth\Enums\DpopMode;
use Haztakki\Auth\Enums\SignOutReason;
use Haztakki\Auth\Exceptions\DpopException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Response;

/**
 * Why a request's token wasn't accepted, and the response that says so.
 *
 * A missing, malformed, unknown, expired, or revoked token all get the same answer. Only a token
 * signed out with a notice still waiting says why, so the application can tell the person.
 *
 * @internal
 */
readonly class TokenFailure
{
    protected const string ATTRIBUTE = 'haztakki-auth.token-failure';

    /**
     * @param  array<string, string>  $headers
     */
    public function __construct(
        public int $status,
        public string $code,
        public string $message,
        public array $headers = [],
        public ?SignOutReason $reason = null,
        public ?string $note = null,
    ) {}

    public static function invalidToken(): self
    {
        return new self(401, 'invalid_token', Lang::get('Unauthenticated.'), [
            'WWW-Authenticate' => static::challenge('error="invalid_token"'),
        ]);
    }

    public static function signedOut(SignOutReason $reason, ?string $note): self
    {
        return new self(401, 'signed_out', $reason->message(), [
            'WWW-Authenticate' => static::challenge('error="invalid_token"'),
        ], $reason, $note);
    }

    public static function dpop(DpopException $exception): self
    {
        return new self(401, $exception->error, $exception->getMessage(), $exception->headers);
    }

    public static function insecure(): self
    {
        return new self(401, 'https_required', Lang::get('Application tokens are only accepted over HTTPS.'), [
            'WWW-Authenticate' => static::challenge('error="invalid_request"'),
        ]);
    }

    public static function throttled(int $seconds): self
    {
        return new self(429, 'too_many_attempts', Lang::choice('Too many attempts. Please try again in :count second.|Too many attempts. Please try again in :count seconds.', $seconds), [
            'Retry-After' => (string) $seconds,
        ]);
    }

    public static function record(Request $request, self $failure): void
    {
        $request->attributes->set(static::ATTRIBUTE, $failure);
    }

    public static function for(Request $request): ?self
    {
        $failure = $request->attributes->get(static::ATTRIBUTE);

        return $failure instanceof self ? $failure : null;
    }

    public static function forget(Request $request): void
    {
        $request->attributes->remove(static::ATTRIBUTE);
    }

    /**
     * The challenge a token-only route answers with when no token came at all.
     */
    public static function unauthenticated(): self
    {
        return new self(401, 'unauthenticated', Lang::get('Unauthenticated.'), [
            'WWW-Authenticate' => static::challenge(),
        ]);
    }

    public static function challenge(?string $error = null): string
    {
        $scheme = DpopMode::configured() === DpopMode::Off ? 'Bearer' : 'DPoP algs="ES256"';

        if ($error === null) {
            return $scheme;
        }

        return $scheme.(str_contains($scheme, ' ') ? ', ' : ' ').$error;
    }

    public function toResponse(): JsonResponse
    {
        return Response::json(array_filter([
            'message' => $this->message,
            'code' => $this->code,
            'reason' => $this->reason?->value,
            'note' => $this->note,
        ], fn (mixed $value): bool => $value !== null), $this->status, [...$this->headers, 'Cache-Control' => 'no-store']);
    }
}
