<?php

namespace Acme;

class AcmeClient
{
    public const LETSENCRYPT_API = 'https://acme-v02.api.letsencrypt.org/directory';
    public const LETSENCRYPT_STAGING_API = 'https://acme-staging-v02.api.letsencrypt.org/directory';

    private HttpClient $http;
    private string $directoryUrl;
    private array $directory = [];

    private ?string $accountKid = null;
    private ?string $privateKey = null;
    private ?array $accountJwk = null;

    public function __construct(string $directoryUrl = self::LETSENCRYPT_API, float $timeout = 30.0)
    {
        $this->directoryUrl = $directoryUrl;
        $this->http = new HttpClient($directoryUrl, $timeout);
    }

    public function getHttp(): HttpClient
    {
        return $this->http;
    }

    public function getDirectory(): array
    {
        if (empty($this->directory)) {
            $this->directory = $this->http->getDirectory();
        }
        return $this->directory;
    }

    public function createAccount(array $contact = [], bool $termsAgreed = true): array
    {
        $payload = [
            'termsOfServiceAgreed' => $termsAgreed,
        ];

        if (!empty($contact)) {
            $payload['contact'] = $contact;
        }

        $this->accountJwk = Crypto::getJwk($this->getKey());
        $response = $this->http->postAsJwk(
            $this->getDirectoryUrl('newAccount'),
            $payload,
            $this->accountJwk,
            $this->privateKey
        );

        if ($response['status'] === 201) {
            $this->accountKid = $response['headers']['Location'] ?? $response['headers']['location'] ?? null;
        }

        return $response;
    }

    public function getAccount(): array
    {
        if (!$this->accountKid) {
            throw new \RuntimeException('Account not created or loaded');
        }

        return $this->http->post(
            $this->accountKid,
            [],
            $this->accountKid,
            $this->privateKey
        );
    }

    public function updateAccount(array $contact): array
    {
        if (!$this->accountKid) {
            throw new \RuntimeException('Account not created or loaded');
        }

        return $this->http->post(
            $this->accountKid,
            ['contact' => $contact],
            $this->accountKid,
            $this->privateKey
        );
    }

    public function createOrder(array $identifiers): array
    {
        $payload = [
            'identifiers' => array_map(function ($identifier) {
                if (is_array($identifier)) {
                    return $identifier;
                }
                return ['type' => 'dns', 'value' => $identifier];
            }, $identifiers),
        ];

        return $this->http->post(
            $this->getDirectoryUrl('newOrder'),
            $payload,
            $this->accountKid,
            $this->privateKey
        );
    }

    public function getOrder(string $orderUrl): array
    {
        return $this->http->post(
            $orderUrl,
            [],
            $this->accountKid,
            $this->privateKey
        );
    }

    public function getAuthorization(string $authzUrl): array
    {
        return $this->http->post(
            $authzUrl,
            [],
            $this->accountKid,
            $this->privateKey
        );
    }

    public function challengeReady(string $challengeUrl): array
    {
        return $this->http->post(
            $challengeUrl,
            {},
            $this->accountKid,
            $this->privateKey
        );
    }

    public function requestCertificate(string $csr): string
    {
        return Crypto::base64UrlEncode($csr);
    }

    public function downloadCertificate(string $certUrl): array
    {
        $response = $this->http->post(
            $certUrl,
            [],
            $this->accountKid,
            $this->privateKey
        );

        return [
            'certificate' => $response['body']['certificate'] ?? null,
            'chain' => $response['body']['certificateChain'] ?? null,
        ];
    }

    public function revokeCertificate(string $certificate, int $reason = 0): array
    {
        $payload = [
            'certificate' => Crypto::base64UrlEncode(Crypto::decodePem($certificate)),
            'reason' => $reason,
        ];

        return $this->http->post(
            $this->getDirectoryUrl('revokeCert'),
            $payload,
            $this->accountKid,
            $this->privateKey
        );
    }

    public function setKey(\OpenSSLAsymmetricKey $key): void
    {
        $this->privateKey = Crypto::exportPrivateKey($key);
    }

    public function setPrivateKey(string $privateKey): void
    {
        $this->privateKey = $privateKey;
        $key = openssl_pkey_get_private($privateKey);
        if (!$key) {
            throw new \RuntimeException('Invalid private key');
        }
        $this->accountJwk = Crypto::getJwk($key);
    }

    public function getKey(): \OpenSSLAsymmetricKey
    {
        if (!$this->privateKey) {
            throw new \RuntimeException('Private key not set');
        }
        return openssl_pkey_get_private($this->privateKey);
    }

    public function getAccountKid(): ?string
    {
        return $this->accountKid;
    }

    public function setAccountKid(string $kid): void
    {
        $this->accountKid = $kid;
    }

    public function getPrivateKey(): ?string
    {
        return $this->privateKey;
    }

    public function generateNewKey(int $keySize = 256): void
    {
        $key = Crypto::generateEcKey($keySize);
        $this->privateKey = Crypto::exportPrivateKey($key);
    }

    private function getDirectoryUrl(string $name): string
    {
        $directory = $this->getDirectory();
        if (!isset($directory[$name])) {
            throw new \RuntimeException("Directory endpoint '{$name}' not found");
        }
        return $directory[$name];
    }

    public function loadAccount(string $kid, string $privateKey): void
    {
        $this->accountKid = $kid;
        $this->setPrivateKey($privateKey);
    }

    public function parseCsr(string $csrPem): array
    {
        $csr = openssl_csr_get_publickey($csrPem);
        $details = openssl_pkey_get_details($csr);

        $domains = [];
        if (isset($details['domains'])) {
            $domains = $details['domains'];
        }

        return [
            'publicKey' => $details['key'],
            'domains' => $domains,
        ];
    }

    public static function generateCsrPem(array $domains, string $privateKey): string
    {
        $key = openssl_pkey_get_private($privateKey);
        if (!$key) {
            throw new \RuntimeException('Invalid private key');
        }

        $config = [
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_EC,
        ];

        $subject = [
            'commonName' => $domains[0],
        ];

        $csr = openssl_csr_new($subject, $key, ['private_key_bits' => 2048]);
        if (!$csr) {
            throw new \RuntimeException('Failed to generate CSR');
        }

        openssl_csr_export($csr, $csrPem);
        return $csrPem;
    }

    public static function encodeCsr(string $csrPem): string
    {
        $csrData = Crypto::decodePem($csrPem);
        return Crypto::base64UrlEncode($csrData);
    }
}
