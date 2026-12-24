<?php

declare(strict_types=1);

return [
    'unauthenticated' => 'Unauthenticated.',
    'https_required' => 'Application tokens are only accepted over HTTPS.',
    'missing_ability' => 'This application isn’t allowed to do that.',
    'dpop' => [
        'required' => 'This application must sign its requests with its key (DPoP).',
        'invalid' => 'The DPoP proof is not valid.',
        'use_nonce' => 'Sign the request again with the server’s nonce.',
        'key_changed' => 'This sign-in was started with another key. Please sign in again.',
    ],
];
