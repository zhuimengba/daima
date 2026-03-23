<?php

return [
    'acme' => [
        'directory_url' => \Acme\AcmeClient::LETSENCRYPT_API,
        'timeout' => 30.0,
        'key_size' => 256,
    ],

    'storage' => [
        'base_path' => '/var/lib/acme/data',
        'account_file' => '/var/lib/acme/data/accounts/current.json',
        'certificates_path' => '/var/lib/acme/data/certificates',
        'orders_path' => '/var/lib/acme/data/orders',
    ],

    'challenges' => [
        'http01' => [
            'web_root' => '/var/www/challenges',
        ],
        'dns01' => [
            'provider' => 'cloudflare',
            'api_token' => '',
        ],
    ],

    'certificate' => [
        'key_type' => 'ec',
        'key_size' => 256,
        'renewal_threshold_days' => 30,
    ],
];
