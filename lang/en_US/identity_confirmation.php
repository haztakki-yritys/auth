<?php

declare(strict_types=1);

// Laravel never falls back from en_US to en_GB, so this
// file reads the English written just once, in en_GB.
return require dirname(__DIR__).'/en_GB/identity_confirmation.php';
