<?php

namespace Acme\Storage;

class FileStorage
{
    private string $basePath;

    public function __construct(string $basePath)
    {
        $this->basePath = rtrim($basePath, '/');

        if (!is_dir($this->basePath)) {
            mkdir($this->basePath, 0755, true);
        }
    }

    public function saveAccount(string $kid, string $privateKey, array $metadata = []): void
    {
        $accountDir = $this->basePath . '/accounts';

        if (!is_dir($accountDir)) {
            mkdir($accountDir, 0755, true);
        }

        $accountData = [
            'kid' => $kid,
            'privateKey' => $privateKey,
            'metadata' => $metadata,
            'created' => date('c'),
        ];

        $this->save($accountDir . '/current.json', json_encode($accountData, JSON_PRETTY_PRINT));
    }

    public function loadAccount(): ?array
    {
        $accountFile = $this->basePath . '/accounts/current.json';

        if (!file_exists($accountFile)) {
            return null;
        }

        $content = file_get_contents($accountFile);
        return json_decode($content, true);
    }

    public function saveCertificate(string $domain, string $cert, string $key, string $chain = null): void
    {
        $certDir = $this->basePath . '/certificates/' . $this->sanitizeDomain($domain);

        if (!is_dir($certDir)) {
            mkdir($certDir, 0755, true);
        }

        $this->save($certDir . '/cert.pem', $cert);
        $this->save($certDir . '/privkey.pem', $key);

        if ($chain) {
            $this->save($certDir . '/chain.pem', $chain);
            $this->save($certDir . '/fullchain.pem', $cert . "\n" . $chain);
        }

        $this->save($certDir . '/metadata.json', json_encode([
            'domain' => $domain,
            'issued' => date('c'),
            'expires' => $this->getCertExpiry($cert),
        ], JSON_PRETTY_PRINT));
    }

    public function loadCertificate(string $domain): ?array
    {
        $certDir = $this->basePath . '/certificates/' . $this->sanitizeDomain($domain);

        if (!is_dir($certDir)) {
            return null;
        }

        return [
            'cert' => file_get_contents($certDir . '/cert.pem'),
            'key' => file_get_contents($certDir . '/privkey.pem'),
            'chain' => file_exists($certDir . '/chain.pem') ? file_get_contents($certDir . '/chain.pem') : null,
            'metadata' => file_exists($certDir . '/metadata.json') ?
                json_decode(file_get_contents($certDir . '/metadata.json'), true) : null,
        ];
    }

    public function listCertificates(): array
    {
        $certBase = $this->basePath . '/certificates';

        if (!is_dir($certBase)) {
            return [];
        }

        $certificates = [];

        foreach (glob($certBase . '/*', GLOB_ONLYDIR) as $dir) {
            $metadataFile = $dir . '/metadata.json';
            if (file_exists($metadataFile)) {
                $certificates[] = json_decode(file_get_contents($metadataFile), true);
            }
        }

        return $certificates;
    }

    public function saveOrder(string $orderId, array $orderData): void
    {
        $orderDir = $this->basePath . '/orders';

        if (!is_dir($orderDir)) {
            mkdir($orderDir, 0755, true);
        }

        $this->save($orderDir . '/' . $this->sanitizeDomain($orderId) . '.json', json_encode($orderData, JSON_PRETTY_PRINT));
    }

    public function loadOrder(string $orderId): ?array
    {
        $orderFile = $this->basePath . '/orders/' . $this->sanitizeDomain($orderId) . '.json';

        if (!file_exists($orderFile)) {
            return null;
        }

        return json_decode(file_get_contents($orderFile), true);
    }

    private function save(string $path, string $content): void
    {
        file_put_contents($path, $content);
        chmod($path, 0600);
    }

    private function sanitizeDomain(string $domain): string
    {
        return preg_replace('/[^a-zA-Z0-9\.\-]/', '_', $domain);
    }

    private function getCertExpiry(string $certPem): ?string
    {
        $cert = openssl_x509_read($certPem);
        if (!$cert) {
            return null;
        }

        $data = openssl_x509_parse($cert);
        return date('c', $data['validTo_time_t']);
    }

    public function getBasePath(): string
    {
        return $this->basePath;
    }
}
