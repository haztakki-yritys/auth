<?php

declare(strict_types=1);

namespace Haztakki\Auth\Exceptions;

use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Foundation\Exceptions\Handler;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Response;
use Illuminate\Validation\ValidationException;

/**
 * An attempt refused until a limit lets it through again. A form shows its message as it
 * shows any other error. A JSON answer is a 429 with Retry-After and a code instead.
 */
class TooManyAttemptsException extends ValidationException
{
    public const string CODE = 'too_many_attempts';

    /**
     * @var int
     */
    public $status = 429;

    /**
     * Seconds until the attempt may be made again.
     */
    public int $retryAfter = 1;

    public static function after(int $seconds, string $field, string $message): static
    {
        $exception = static::withMessages([$field => $message]);
        $exception->retryAfter = max(1, $seconds);

        return $exception;
    }

    public function render(Request $request): ?JsonResponse
    {
        if (! $this->rendersJson($request)) {
            return null;
        }

        return Response::json([
            'message' => $this->getMessage(),
            'code' => static::CODE,
            'errors' => $this->errors(),
        ], $this->status, [
            'Retry-After' => (string) $this->retryAfter,
            'Cache-Control' => 'no-store',
        ]);
    }

    /**
     * Whether the application answers this request with JSON, as its exception handler
     * decides, so routes it renders as JSON whatever the Accept header get one too.
     */
    protected function rendersJson(Request $request): bool
    {
        /** @var ExceptionHandler $handler */
        $handler = App::make(ExceptionHandler::class);

        if (! $handler instanceof Handler) {
            return $request->expectsJson();
        }

        $exception = $this;

        return (fn (): bool => (bool) $this->shouldReturnJson($request, $exception))->call($handler);
    }
}
