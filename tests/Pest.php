<?php

declare(strict_types=1);

use Haztakki\Auth\Tests\EmailAndPasswordTestCase;
use Haztakki\Auth\Tests\TestCase;
use Illuminate\Support\Facades\Http;

pest()->extend(TestCase::class)
    ->beforeEach(function (): void {
        Http::preventStrayRequests();

        Http::fake([
            'https://countries.dev/*' => Http::response([
                'countryCode' => 'EE',
            ], 200),
        ]);
    })
    ->in('Feature');

pest()->extend(EmailAndPasswordTestCase::class)
    ->beforeEach(function (): void {
        Http::preventStrayRequests();
    })
    ->in('EmailAndPassword');
