<?php

declare(strict_types=1);

namespace Haztakki\Auth\Exceptions;

use Illuminate\Contracts\Debug\ShouldntReport;
use Illuminate\Http\JsonResponse;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\Facades\Response;
use RuntimeException;

/**
 * An application signing in over plain HTTP, where its token could be read on the way.
 */
class InsecureRequestException extends RuntimeException implements ShouldntReport
{
    public function __construct()
    {
        parent::__construct(Lang::get('Application tokens are only accepted over HTTPS.'));
    }

    public function render(): JsonResponse
    {
        return Response::json([
            'message' => $this->getMessage(),
            'code' => 'https_required',
        ], 400, ['Cache-Control' => 'no-store']);
    }
}
