<?php

namespace Acme\ChallengeHandler;

class FileSystemHttp01Handler extends Http01Handler
{
    public function setup(string $token, string $keyAuthorization): bool
    {
        $path = $this->getChallengePath($token);

        if (!$this->ensureDirectoryExists($path)) {
            return false;
        }

        $result = file_put_contents($path, $keyAuthorization);

        return $result !== false;
    }

    public function cleanup(string $token, string $keyAuthorization): bool
    {
        $path = $this->getChallengePath($token);

        if (file_exists($path)) {
            return unlink($path);
        }

        return true;
    }

    public function verify(string $token, string $keyAuthorization): bool
    {
        $path = $this->getChallengePath($token);

        if (!file_exists($path)) {
            return false;
        }

        $content = file_get_contents($path);
        return $content === $keyAuthorization;
    }
}
