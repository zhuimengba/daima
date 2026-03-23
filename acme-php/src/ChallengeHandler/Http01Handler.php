<?php

namespace Acme\ChallengeHandler;

use Acme\Crypto;

abstract class Http01Handler
{
    protected string $webRoot;

    public function __construct(string $webRoot)
    {
        $this->webRoot = rtrim($webRoot, '/');
    }

    abstract public function setup(string $token, string $keyAuthorization): bool;

    abstract public function cleanup(string $token, string $keyAuthorization): bool;

    protected function getChallengePath(string $token): string
    {
        return $this->webRoot . '/.well-known/acme-challenge/' . $token;
    }

    protected function ensureDirectoryExists(string $path): bool
    {
        $dir = dirname($path);
        if (!is_dir($dir)) {
            return mkdir($dir, 0755, true);
        }
        return true;
    }
}
