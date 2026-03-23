<?php

namespace Acme;

class Order
{
    public const STATUS_PENDING = 'pending';
    public const STATUS_READY = 'ready';
    public const STATUS_PROCESSING = 'processing';
    public const STATUS_VALID = 'valid';
    public const STATUS_INVALID = 'invalid';

    private string $url;
    private string $status;
    private array $identifiers;
    private array $authorizations;
    private ?string $finalizeUrl;
    private ?string $certificateUrl;
    private \DateTime $createdAt;

    public function __construct(
        string $url,
        string $status,
        array $identifiers,
        array $authorizations = [],
        ?string $finalizeUrl = null,
        ?string $certificateUrl = null
    ) {
        $this->url = $url;
        $this->status = $status;
        $this->identifiers = $identifiers;
        $this->authorizations = $authorizations;
        $this->finalizeUrl = $finalizeUrl;
        $this->certificateUrl = $certificateUrl;
        $this->createdAt = new \DateTime();
    }

    public static function fromResponse(array $response, string $url): self
    {
        return new self(
            $url,
            $response['status'] ?? self::STATUS_PENDING,
            $response['identifiers'] ?? [],
            $response['authorizations'] ?? [],
            $response['finalize'] ?? null,
            $response['certificate'] ?? null
        );
    }

    public function getUrl(): string
    {
        return $this->url;
    }

    public function getStatus(): string
    {
        return $this->status;
    }

    public function getIdentifiers(): array
    {
        return $this->identifiers;
    }

    public function getAuthorizations(): array
    {
        return $this->authorizations;
    }

    public function getFinalizeUrl(): ?string
    {
        return $this->finalizeUrl;
    }

    public function getCertificateUrl(): ?string
    {
        return $this->certificateUrl;
    }

    public function getCreatedAt(): \DateTime
    {
        return $this->createdAt;
    }

    public function isPending(): bool
    {
        return $this->status === self::STATUS_PENDING;
    }

    public function isReady(): bool
    {
        return $this->status === self::STATUS_READY;
    }

    public function isProcessing(): bool
    {
        return $this->status === self::STATUS_PROCESSING;
    }

    public function isValid(): bool
    {
        return $this->status === self::STATUS_VALID;
    }

    public function isInvalid(): bool
    {
        return $this->status === self::STATUS_INVALID;
    }

    public function toArray(): array
    {
        return [
            'url' => $this->url,
            'status' => $this->status,
            'identifiers' => $this->identifiers,
            'authorizations' => $this->authorizations,
            'finalizeUrl' => $this->finalizeUrl,
            'certificateUrl' => $this->certificateUrl,
            'createdAt' => $this->createdAt->format('c'),
        ];
    }
}
