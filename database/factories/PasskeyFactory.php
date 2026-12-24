<?php

declare(strict_types=1);

namespace Haztakki\Auth\Database\Factories;

use Haztakki\Auth\AuthConfiguration;
use Haztakki\Auth\Models\Passkey;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Support\Str;

/**
 * @extends Factory<Passkey>
 */
class PasskeyFactory extends Factory
{
    /**
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        return [
            'user_id' => AuthConfiguration::userModel()::factory(),
            'name' => 'Laptop',
            'credential_id' => Str::random(32),
            'credential' => [],
        ];
    }

    public function modelName(): string
    {
        return AuthConfiguration::passkeyModel();
    }
}
