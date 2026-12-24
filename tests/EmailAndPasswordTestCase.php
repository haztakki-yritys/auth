<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests;

use Haztakki\Auth\Enums\Feature;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;
use Laravel\Passkeys\Passkeys;
use ReflectionProperty;

abstract class EmailAndPasswordTestCase extends TestCase
{
    protected function setUp(): void
    {
        $this->forgetPublishedPaths();

        parent::setUp();
    }

    protected function tearDown(): void
    {
        parent::tearDown();

        (new ReflectionProperty(Passkeys::class, 'registersRoutes'))->setValue(null, true);

        $this->forgetPublishedPaths();
    }

    /**
     * @param  Application  $application
     */
    protected function defineEnvironment(mixed $application): void
    {
        parent::defineEnvironment($application);

        foreach (Feature::cases() as $feature) {
            $application->make(Repository::class)->set('haztakki-auth.features.'.$feature->value, false);
        }
    }

    protected function forgetPublishedPaths(): void
    {
        (new ReflectionProperty(ServiceProvider::class, 'publishes'))->setValue(null, []);

        (new ReflectionProperty(ServiceProvider::class, 'publishGroups'))->setValue(null, []);
    }
}
