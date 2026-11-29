<?php

declare(strict_types=1);

namespace Haztakki\Auth\Database\Factories;

use Haztakki\Auth\AuthConfig;
use Haztakki\Auth\Models\RecognisedDevice;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;

/**
 * @extends Factory<RecognisedDevice>
 */
class RecognisedDeviceFactory extends Factory
{
    protected $model = RecognisedDevice::class;

    /**
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        return [
            'user_id' => AuthConfig::userModel()::factory(),
            'device_id' => (string) Str::uuid(),
            'ip_address' => $this->faker->ipv4(),
            'user_agent' => $this->faker->userAgent(),
            'country' => 'FI',
            'last_seen_at' => Date::now(),
        ];
    }

    public function modelName(): string
    {
        return AuthConfig::recognisedDeviceModel();
    }
}
