<?php

declare(strict_types=1);

return [
    'button_fallback' => 'If the button doesn’t work, copy this link into your browser:',
    'link_expiry' => [
        'days' => 'This link expires in :count day.|This link expires in :count days.',
        'hours' => 'This link expires in :count hour.|This link expires in :count hours.',
        'minutes' => 'This link expires in :count minute.|This link expires in :count minutes.',
    ],
    'reset_password_prompt' => [
        'warning' => 'If you didn’t do this, reset your password now.',
        'action' => 'Reset your password',
    ],
    'review_security_prompt' => [
        'warning' => 'If you didn’t do this, review your security settings now.',
        'action' => 'Review your security settings',
    ],
    'ignore' => 'If you didn’t ask for this, you can ignore this email.',
    'account_deletion_cancelled' => [
        'subject' => 'Your account won’t be deleted',
    ],
    'account_deletion_scheduled' => [
        'subject' => 'Your account will be deleted',
        'deletes_on' => 'It will be deleted on :date. Until then, you can sign in and keep it.',
        'warning' => 'If you didn’t ask for this, sign in and keep your account, then reset your password.',
        'action' => 'Sign in',
    ],
    'account_reclaimed' => [
        'subject' => 'Your account was reclaimed by its previous email address',
        'address' => 'Address now on the account',
        'signed_out' => 'The account was signed out everywhere and its password was replaced.',
    ],
    'confirm_email_change' => [
        'subject' => 'Confirm your new email address',
        'address' => 'Confirm that you want to use :email for your account.',
        'action' => 'Confirm your new email address',
    ],
    'email_change_cancelled' => [
        'subject' => 'Your email address change was cancelled',
        'address' => 'Requested address',
    ],
    'email_changed' => [
        'subject' => 'Your email address was changed',
        'old_address' => 'Old address',
        'new_address' => 'New address',
        'warning' => 'If you didn’t do this, secure your account now.',
        'action' => 'Secure your account',
    ],
    'invitation' => [
        'subject' => 'You’ve been invited to :app',
        'expiry' => 'The link lasts :count day.|The link lasts :count days.',
        'action' => 'Set up your account',
    ],
    'passkey_changed' => [
        'subjects' => [
            'added' => 'A passkey was added',
            'removed' => 'A passkey was removed',
        ],
        'passkey' => 'Passkey',
    ],
    'password_changed' => [
        'subjects' => [
            'changed' => 'Your password was changed',
            'reset' => 'Your password was reset',
        ],
        'signed_out' => 'Your other devices were signed out.',
    ],
    'phone_change_cancelled' => [
        'subject' => 'Your phone number change was cancelled',
        'number' => 'Requested number',
    ],
    'phone_changed' => [
        'subjects' => [
            'added' => 'Your phone number was added',
            'replaced' => 'Your phone number was changed',
            'removed' => 'Your phone number was removed',
        ],
        'number' => 'Phone number',
    ],
    'reset_password' => [
        'subject' => 'Reset your password',
        'introduction' => 'Choose a new password for your account.',
        'action' => 'Reset your password',
    ],
    'sign_in_code' => [
        'subjects' => [
            'new_device' => 'Confirm it’s you signing in',
            'sign_in' => 'Your sign-in code',
        ],
        'code' => 'Your code is :code. It lasts :count minute.|Your code is :code. It lasts :count minutes.',
        'warning' => 'If this wasn’t you, someone has your password. Reset it now.',
    ],
    'two_factor_changed' => [
        'subjects' => [
            'enabled' => 'Two-factor authentication was turned on',
            'disabled' => 'Two-factor authentication was turned off',
        ],
    ],
    'two_factor_reset_ready' => [
        'subject' => 'Turn off two-factor authentication',
        'lapses_at' => 'You can now turn off two-factor authentication. The link works until :time.',
        'warning' => 'If this wasn’t you, don’t use the link, and reset your password.',
        'action' => 'Turn off two-factor authentication',
    ],
    'two_factor_reset_requested' => [
        'subject' => 'Someone asked to turn off two-factor authentication',
        'available_at' => 'It can be turned off after :time, from a link sent to this address.',
        'warning' => 'If this wasn’t you, cancel it now and reset your password.',
        'action' => 'Cancel',
    ],
    'unrecognised_sign_in' => [
        'subjects' => [
            'country' => 'New sign-in from a new country',
            'device' => 'New sign-in from a new device',
        ],
        'details' => [
            'time' => 'Time',
            'ip_address' => 'IP address',
            'device' => 'Device',
            'location' => 'Location',
            'provider' => 'Signed in with',
        ],
        'warning' => 'If this wasn’t you, reset your password now.',
    ],
    'verify_email' => [
        'subject' => 'Verify your email address',
        'introduction' => 'Confirm your email address to finish setting up your account.',
        'action' => 'Verify your email address',
        'ignore' => 'If you didn’t create an account, you can ignore this email.',
    ],
];
