<?php

declare(strict_types=1);

// Laravel never falls back from en to en_GB, so this
// file reads the English written once in en_GB.
return require dirname(__DIR__).'/en_GB/identity_confirmation.php';
