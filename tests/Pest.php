<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Identifiers\KeyIdentifier;
use Haztakki\Auth\Identifiers\SqidIdentifier;
use Haztakki\Auth\Identifiers\UuidIdentifier;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Tests\EmailAndPasswordTestCase;
use Haztakki\Auth\Tests\TestCase;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Facades\URL;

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

function useIdentifier(string $name): void
{
    if ($name === 'uuid' && ! Schema::hasColumn('users', 'uuid')) {
        Schema::table('users', function (Blueprint $table): void {
            $table->uuid('uuid')->nullable()->unique();
        });
    }

    Config::set('haztakki-auth.identifier', match ($name) {
        'id' => KeyIdentifier::class,
        'uuid' => UuidIdentifier::class,
        'sqid' => SqidIdentifier::class,
    });
}

function emailChangeUrl(User $user, string $email): string
{
    return URL::temporarySignedRoute(AuthConfig::routeName('email_change_confirm'), now()->addHour(), [
        'user' => $user->identifier(),
        'email' => $email,
    ]);
}
