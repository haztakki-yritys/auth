<?php

declare(strict_types=1);

arch('no class is final, so applications can extend any of them')
    ->expect('Haztakki\Auth')
    ->classes()
    ->not->toBeFinal();

it('never names a package version in a source file', function (): void {
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__, 2).'/src', FilesystemIterator::SKIP_DOTS));

    foreach ($files as $file) {
        expect(preg_match('/(?<![\d.])0\.\d+(?![\d.])/', (string) file_get_contents((string) $file)))
            ->toBe(0, "{$file} names a version.");
    }
});
