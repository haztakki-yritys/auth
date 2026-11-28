<?php

declare(strict_types=1);

arch('no class is final, so applications can extend any of them')
    ->expect('Haztakki\Auth')
    ->classes()
    ->not->toBeFinal();
