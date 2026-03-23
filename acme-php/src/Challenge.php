<?php

namespace Acme;

class Challenge
{
    public const TYPE_HTTP01 = 'http-01';
    public const TYPE_DNS01 = 'dns-01';

    private string $type;
    private string $token;
    private string $authorization;
    private string $url;

    public function __construct(string $type, string $token, string $authorization, string $url)
    {
        $this->type = $type;
        $this->token = $token;
        $this->authorization = $authorization;
        $this->url = $url;
    }

    public function getType(): string
    {
        return $this->type;
    }

    public function getToken(): string
    {
        return $this->token;
    }

    public function getAuthorization(): string
    {
        return $this->authorization;
    }

    public function getUrl(): string
    {
        return $this->url;
    }

    public function getKeyAuthorization(array $jwk): string
    {
        return $this->token . '.' . Crypto::getThumbprint($jwk);
    }

    public static function fromArray(array $data): self
    {
        $type = $data['type'] ?? '';
        $token = $data['token'] ?? '';
        $authorization = $data['authorization'] ?? '';
        $url = $data['url'] ?? '';

        return new self($type, $token, $authorization, $url);
    }

    public function toArray(): array
    {
        return [
            'type' => $this->type,
            'token' => $this->token,
            'authorization' => $this->authorization,
            'url' => $this->url,
        ];
    }
}
