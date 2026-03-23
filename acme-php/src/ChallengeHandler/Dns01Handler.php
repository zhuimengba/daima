<?php

namespace Acme\ChallengeHandler;

use Acme\Crypto;

abstract class Dns01Handler
{
    protected string $domain;
    protected string $apiKey;
    protected string $apiSecret;

    public function __construct(string $domain, string $apiKey = '', string $apiSecret = '')
    {
        $this->domain = $domain;
        $this->apiKey = $apiKey;
        $this->apiSecret = $apiSecret;
    }

    abstract public function setup(string $token, string $keyAuthorization): bool;

    abstract public function cleanup(string $token, string $keyAuthorization): bool;

    protected function getTxtRecordName(string $token): string
    {
        $acmeToken = '_acme-challenge';
        $domainParts = explode('.', $this->domain);

        if (count($domainParts) > 2) {
            array_shift($domainParts);
            return $acmeToken . '.' . implode('.', $domainParts);
        }

        return $acmeToken . '.' . $this->domain;
    }

    protected function computeTxtValue(string $keyAuthorization): string
    {
        return Crypto::base64UrlEncode(hash('sha256', $keyAuthorization, true));
    }
}
