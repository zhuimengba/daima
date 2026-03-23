<?php

namespace Acme;

class Certificate
{
    private string $domain;
    private string $certPem;
    private string $keyPem;
    private ?string $chainPem;
    private ?string $fullChainPem;
    private \DateTime $issuedAt;
    private \DateTime $expiresAt;

    public function __construct(
        string $domain,
        string $certPem,
        string $keyPem,
        ?string $chainPem = null
    ) {
        $this->domain = $domain;
        $this->certPem = $certPem;
        $this->keyPem = $keyPem;
        $this->chainPem = $chainPem;
        $this->fullChainPem = $chainPem ? $certPem . "\n" . $chainPem : null;
        $this->parseCertificate();
    }

    private function parseCertificate(): void
    {
        $cert = openssl_x509_read($this->certPem);

        if (!$cert) {
            throw new \RuntimeException('Invalid certificate PEM');
        }

        $data = openssl_x509_parse($cert);

        $this->issuedAt = new \DateTime('@' . $data['validFrom_time_t']);
        $this->expiresAt = new \DateTime('@' . $data['validTo_time_t']);

        openssl_x509_free($cert);
    }

    public function getDomain(): string
    {
        return $this->domain;
    }

    public function getCertPem(): string
    {
        return $this->certPem;
    }

    public function getKeyPem(): string
    {
        return $this->keyPem;
    }

    public function getChainPem(): ?string
    {
        return $this->chainPem;
    }

    public function getFullChainPem(): ?string
    {
        return $this->fullChainPem;
    }

    public function getIssuedAt(): \DateTime
    {
        return $this->issuedAt;
    }

    public function getExpiresAt(): \DateTime
    {
        return $this->expiresAt;
    }

    public function isExpired(): bool
    {
        return $this->expiresAt < new \DateTime();
    }

    public function daysUntilExpiry(): int
    {
        $now = new \DateTime();
        $interval = $now->diff($this->expiresAt);
        return $interval->days;
    }

    public function needsRenewal(int $thresholdDays = 30): bool
    {
        return $this->daysUntilExpiry() <= $thresholdDays;
    }

    public static function fromFiles(string $domain, string $certFile, string $keyFile, ?string $chainFile = null): self
    {
        if (!file_exists($certFile) || !file_exists($keyFile)) {
            throw new \RuntimeException('Certificate or key file not found');
        }

        $certPem = file_get_contents($certFile);
        $keyPem = file_get_contents($keyFile);
        $chainPem = $chainFile && file_exists($chainFile) ? file_get_contents($chainFile) : null;

        return new self($domain, $certPem, $keyPem, $chainPem);
    }

    public function getSubject(): array
    {
        $cert = openssl_x509_read($this->certPem);
        $data = openssl_x509_parse($cert);
        openssl_x509_free($cert);

        return $data['subject'] ?? [];
    }

    public function getSans(): array
    {
        $cert = openssl_x509_read($this->certPem);
        $data = openssl_x509_parse($cert);
        openssl_x509_free($cert);

        $san = $data['extensions']['subjectAltName'] ?? null;
        if (!$san) {
            return [];
        }

        $sans = [];
        $entries = explode(', ', $san);
        foreach ($entries as $entry) {
            $parts = explode(': ', $entry);
            if (count($parts) === 2) {
                $sans[] = ['type' => $parts[0], 'value' => $parts[1]];
            }
        }

        return $sans;
    }

    public function verify(string $domain): bool
    {
        $cert = openssl_pkey_get_public($this->certPem);
        $certData = openssl_x509_parse($this->certPem);

        $san = $certData['extensions']['subjectAltName'] ?? null;

        if ($san) {
            $sans = explode(', ', $san);
            foreach ($sans as $entry) {
                list($type, $value) = explode(': ', $entry);
                if ($type === 'DNS' && $value === $domain) {
                    return true;
                }
            }
        }

        return ($certData['subject']['CN'] ?? '') === $domain;
    }
}
