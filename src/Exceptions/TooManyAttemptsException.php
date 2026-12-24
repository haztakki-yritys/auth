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

// A form shows its message as it shows any other error, but a
// JSON answer is a 429 with Retry-After and a code instead.
class TooManyAttemptsException extends ValidationException
{
    /**
     * @var int
     */
    public $status = 429;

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
            'code' => $this->errorCode(),
            'errors' => $this->errors(),
        ], $this->status, [
            'Retry-After' => (string) $this->retryAfter,
            'Cache-Control' => 'no-store',
        ]);
    }

    public function errorCode(): string
    {
        return 'too_many_attempts';
    }

    // The exception handler decides, so a route it renders as
    // JSON whatever the Accept header gets JSON here too.
    protected function rendersJson(Request $request): bool
    {
        /**
         * @var ExceptionHandler $handler
         */
        $handler = App::make(ExceptionHandler::class);

        if (! $handler instanceof Handler) {
            return $request->expectsJson();
        }

        $exception = $this;

        return (fn (): bool => (bool) $this->shouldReturnJson($request, $exception))->call($handler);
    }
}
