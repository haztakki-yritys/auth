<?php

declare(strict_types=1);

namespace Haztakki\Auth\Tests;

use Haztakki\Auth\Enums\Feature;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Support\ServiceProvider;
use Laravel\Passkeys\Passkeys;
use ReflectionProperty;

/**
 * An application that uses email and password only: every optional
 * feature is switched off.
 */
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

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        foreach (Feature::cases() as $feature) {
            $app->make(Repository::class)->set('haztakki-auth.features.' . $feature->value, false);
        }
    }

    /**
     * Service providers keep the paths they publish in static properties,
     * which would otherwise carry over from other tests.
     */
    protected function forgetPublishedPaths(): void
    {
        (new ReflectionProperty(ServiceProvider::class, 'publishes'))->setValue(null, []);
        (new ReflectionProperty(ServiceProvider::class, 'publishGroups'))->setValue(null, []);
    }
}
