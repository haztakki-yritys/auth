<?php

declare(strict_types=1);

namespace Haztakki\Auth\Database\Factories;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Models\DeviceSession;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;

/**
 * @extends Factory<DeviceSession>
 */
class DeviceSessionFactory extends Factory
{
    /**
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        return [
            'user_id' => AuthConfiguration::userModel()::factory(),
            'session_id' => Str::random(40),
            'ip_address' => $this->faker->ipv4(),
            'user_agent' => $this->faker->userAgent(),
            'last_activity' => Date::now()->getTimestamp(),
        ];
    }

    // Only the hash is kept, so nothing can send this token. Use the method
    // DeviceTokenService::issue() for a token an application can send.
    public function token(): static
    {
        return $this->state(fn (): array => [
            'session_id' => null,
            'token_hash' => hash('sha256', Str::random(64)),
            'token_key_id' => null,
            'abilities' => ['*'],
            'client_name' => 'Test application',
            'device_name' => 'Test device',
            'created_at' => Date::now(),
        ]);
    }

    public function named(string $clientName, ?string $deviceName = null): static
    {
        return $this->state(fn (): array => [
            'client_name' => $clientName,
            'device_name' => $deviceName,
        ]);
    }

    public function modelName(): string
    {
        return AuthConfiguration::deviceSessionModel();
    }
}
