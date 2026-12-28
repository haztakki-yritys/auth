<?php

declare(strict_types=1);

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Identifiers\KeyIdentifier;
use Haztakki\Auth\Identifiers\SqidIdentifier;
use Haztakki\Auth\Identifiers\UlidIdentifier;
use Haztakki\Auth\Identifiers\UuidIdentifier;
use Haztakki\Auth\Models\User;
use Haztakki\Auth\Notifications\Invitation;
use Haztakki\Auth\Services\DeviceTokenService;
use Haztakki\Auth\Support\Client;
use Haztakki\Auth\Support\NewDeviceToken;
use Haztakki\Auth\Testing\DpopKey;
use Haztakki\Auth\Tests\EmailAndPasswordTestCase;
use Haztakki\Auth\Tests\Fixtures\User as FixtureUser;
use Haztakki\Auth\Tests\TestCase;
use Haztakki\Auth\Tests\UlidKeyTestCase;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\URL;
use Illuminate\Testing\TestResponse;
use PragmaRX\Google2FA\Google2FA;

pest()
    ->extend(TestCase::class)
    ->beforeEach(function (): void {
        Http::preventStrayRequests();

        Http::fake([
            'https://countries.dev/*' => Http::response([
                'countryCode' => 'EE',
            ], 200),
        ]);
    })
    ->in('Feature');

pest()
    ->extend(EmailAndPasswordTestCase::class)
    ->beforeEach(function (): void {
        Http::preventStrayRequests();
    })
    ->in('EmailAndPassword');

pest()
    ->extend(UlidKeyTestCase::class)
    ->in('UlidKeys');

function useIdentifier(string $name): void
{
    Config::set('haztakki-auth.identifier', match ($name) {
        'id' => KeyIdentifier::class,
        'uuid' => UuidIdentifier::class,
        'ulid' => UlidIdentifier::class,
        'sqid' => SqidIdentifier::class,
    });
}

/**
 * @param  array<string, mixed>  $columns
 */
function updateColumns(Model $model, array $columns): void
{
    foreach ($columns as $column => $value) {
        $model->setAttribute($column, $value);
    }

    $model->save();
}

function signInRequest(string $path = '/api/sign-in'): Request
{
    return Request::create('https://example.test'.$path, 'POST', server: ['REMOTE_ADDR' => '10.0.0.1']);
}

function invitationRequest(User $user): Request
{
    $url = null;

    Notification::assertSentTo($user, Invitation::class, function (Invitation $notification) use (&$url): bool {
        $url = $notification->url;

        return true;
    });

    return Request::create((string) $url, 'POST');
}

function currentOtp(): string
{
    return (new Google2FA)->getCurrentOtp('TESTSECRET234567');
}

function emailChangeUrl(User $user, string $email): string
{
    return URL::temporarySignedRoute(AuthConfig::routeName('email_change_confirm'), Date::now()->addHour(), [
        'user' => $user->identifier(),
        'email' => $email,
    ]);
}

function issueToken(FixtureUser $user, ?DpopKey $key = null, ?array $abilities = null): NewDeviceToken
{
    return App::make(DeviceTokenService::class)->issue(
        $user,
        Request::create('https://example.test/api/sign-in', 'POST', server: ['REMOTE_ADDR' => '10.0.0.1', 'HTTP_USER_AGENT' => 'Notes/1.0']),
        new Client('Notes for Android', 'android', '1.0', 'Pixel 9', dpopJkt: $key?->thumbprint()),
        $abilities,
    );
}

function callWithToken(string $method, string $path, string $token, ?DpopKey $key, array $claims = [], ?string $scheme = null): TestResponse
{
    $url = 'https://example.test'.$path;

    $headers = ['Authorization' => ($scheme ?? ($key === null ? 'Bearer' : 'DPoP')).' '.$token, 'Accept' => 'application/json'];

    if ($key instanceof DpopKey) {
        $headers['DPoP'] = $key->proof($method, $url, accessToken: $token, claims: $claims);
    }

    return test()->call(
        $method,
        $url,
        server: collect($headers)
            ->mapWithKeys(fn (string $value, string $name): array => ['HTTP_'.strtoupper(str_replace('-', '_', $name)) => $value])
            ->all(),
    );
}
