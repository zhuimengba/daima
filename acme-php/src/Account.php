<?php

namespace Acme;

class Account
{
    private string $kid;
    private string $privateKey;
    private array $contact;
    private string $status;
    private \DateTime $createdAt;

    public function __construct(
        string $kid,
        string $privateKey,
        array $contact = [],
        string $status = 'valid'
    ) {
        $this->kid = $kid;
        $this->privateKey = $privateKey;
        $this->contact = $contact;
        $this->status = $status;
        $this->createdAt = new \DateTime();
    }

    public static function fromResponse(array $response, string $kid, string $privateKey): self
    {
        return new self(
            $kid,
            $privateKey,
            $response['contact'] ?? [],
            $response['status'] ?? 'valid'
        );
    }

    public function getKid(): string
    {
        return $this->kid;
    }

    public function getPrivateKey(): string
    {
        return $this->privateKey;
    }

    public function getContact(): array
    {
        return $this->contact;
    }

    public function getStatus(): string
    {
        return $this->status;
    }

    public function isValid(): bool
    {
        return $this->status === 'valid';
    }

    public function isDeactivated(): bool
    {
        return $this->status === 'deactivated';
    }

    public function isRevoked(): bool
    {
        return $this->status === 'revoked';
    }

    public function getCreatedAt(): \DateTime
    {
        return $this->createdAt;
    }

    public function getJwk(): array
    {
        $key = openssl_pkey_get_private($this->privateKey);
        if (!$key) {
            throw new \RuntimeException('Invalid private key');
        }
        return Crypto::getJwk($key);
    }

    public function toArray(): array
    {
        return [
            'kid' => $this->kid,
            'contact' => $this->contact,
            'status' => $this->status,
            'createdAt' => $this->createdAt->format('c'),
        ];
    }
}
