<?php

declare(strict_types=1);

use Haztakki\Auth\AuthServiceProvider;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\App;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Lang;
use Illuminate\Support\ServiceProvider;
use Symfony\Component\Finder\Finder;
use Symfony\Component\Finder\SplFileInfo;

/**
 * @return array<string, string>
 */
function packageStrings(): array
{
    return collect(glob(dirname(__DIR__, 2).'/lang/en_GB/*.php') ?: [])
        ->flatMap(fn (string $path): array => Arr::dot(require $path, 'haztakki-auth::'.basename($path, '.php').'.'))
        ->all();
}

/**
 * @return list<string>
 */
function keysThePackageReads(): array
{
    $code = Finder::create()
        ->files()
        ->name('*.php')
        ->in([dirname(__DIR__, 2).'/src', dirname(__DIR__, 2).'/resources']);

    return collect($code)
        ->flatMap(function (SplFileInfo $file): array {
            preg_match_all("/'(haztakki-auth::[a-z_.]+)'/", $file->getContents(), $keys);

            return $keys[1];
        })
        ->unique()
        ->values()
        ->all();
}

it('shows its English copy, not its keys, whichever English locale the application uses', function (string $locale): void {
    App::setLocale($locale);

    Lang::setFallback($locale);

    foreach (packageStrings() as $key => $text) {
        expect(Lang::get($key))->toBe($text);
    }
})
    ->with(['en', 'en_GB', 'en_US']);

it('shows its English copy in an application whose language has no translation', function (string $fallback): void {
    App::setLocale('fi');

    Lang::setFallback($fallback);

    expect(Lang::get('haztakki-auth::devices.unknown'))->toBe('Unknown device');
})
    ->with(['en', 'en_GB', 'en_US']);

it('keeps the same files in every English locale', function (string $locale): void {
    $files = fn (string $locale): array => array_map(basename(...), glob(dirname(__DIR__, 2)."/lang/{$locale}/*.php") ?: []);

    expect($files($locale))->toBe($files('en_GB'));
})
    ->with(['en', 'en_US']);

it('has a string for every key it reads', function (): void {
    expect(array_diff(keysThePackageReads(), array_keys(packageStrings())))->toBe([]);
});

it('reads every string in its language files', function (): void {
    $read = keysThePackageReads();

    $unread = collect(array_keys(packageStrings()))
        ->reject(fn (string $key): bool => collect($read)->contains(fn (string $reading): bool => $key === $reading || str_starts_with($key, "{$reading}.")))
        ->values()
        ->all();

    expect($unread)->toBe([]);
});

it('publishes its language files for the application to override', function (): void {
    expect(ServiceProvider::pathsToPublish(AuthServiceProvider::class, 'haztakki-auth-lang'))
        ->toBe([dirname(__DIR__, 2).'/lang' => App::langPath('vendor/haztakki-auth')]);
});

it('shows a string the application changed in its published en_GB file to an application on en', function (): void {
    $lang = sys_get_temp_dir().'/haztakki-auth-lang-'.bin2hex(random_bytes(8));

    foreach (ServiceProvider::pathsToPublish(AuthServiceProvider::class, 'haztakki-auth-lang') as $from => $to) {
        File::copyDirectory($from, str_replace(App::langPath(), $lang, $to));
    }

    $published = "{$lang}/vendor/haztakki-auth/en_GB/devices.php";

    File::put($published, str_replace("'Unknown device'", "'Unrecognised device'", File::get($published)));

    Lang::getLoader()->addPath($lang);

    App::setLocale('en');

    expect(Lang::get('haztakki-auth::devices.unknown'))
        ->toBe('Unrecognised device')
        ->and(Lang::get('haztakki-auth::devices.name', ['browser' => 'Firefox', 'system' => 'Linux']))
        ->toBe('Firefox on Linux');

    File::deleteDirectory($lang);
});
