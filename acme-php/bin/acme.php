#!/usr/bin/env php
<?php

require_once __DIR__ . '/../vendor/autoload.php';

use Acme\AcmeClient;
use Acme\Crypto;
use Acme\Storage\FileStorage;
use Acme\ChallengeHandler\FileSystemHttp01Handler;

class AcmeCli
{
    private AcmeClient $client;
    private FileStorage $storage;
    private string $configPath;

    public function __construct(string $dataDir = '/etc/acme/data')
    {
        $this->storage = new FileStorage($dataDir);
        $this->configPath = $dataDir;
        $this->client = new AcmeClient();
    }

    public function run(array $args): int
    {
        if (empty($args)) {
            return $this->showHelp();
        }

        $command = array_shift($args);

        try {
            return match ($command) {
                'register' => $this->register($args),
                'list' => $this->listCertificates(),
                'issue' => $this->issueCertificate($args),
                'renew' => $this->renewCertificate($args),
                'revoke' => $this->revokeCertificate($args),
                'check' => $this->checkCertificate($args),
                'status' => $this->showStatus(),
                default => $this->showHelp(),
            };
        } catch (\Exception $e) {
            echo "Error: " . $e->getMessage() . "\n";
            return 1;
        }
    }

    private function register(array $args): int
    {
        $contact = $args[0] ?? null;

        if (!$this->loadAccount()) {
            $this->client->generateNewKey();
        }

        $contactArray = $contact ? ['mailto:' . $contact] : [];

        echo "Registering ACME account...\n";

        $response = $this->client->createAccount($contactArray);

        if ($response['status'] === 201 || $response['status'] === 200) {
            $kid = $this->client->getAccountKid();
            $privateKey = $this->client->getPrivateKey();

            $this->storage->saveAccount($kid, $privateKey, [
                'contact' => $contactArray,
            ]);

            echo "Account registered successfully!\n";
            echo "Account ID: {$kid}\n";
            return 0;
        }

        echo "Registration failed: " . json_encode($response['body']) . "\n";
        return 1;
    }

    private function listCertificates(): int
    {
        $certificates = $this->storage->listCertificates();

        if (empty($certificates)) {
            echo "No certificates found.\n";
            return 0;
        }

        echo "Issued Certificates:\n";
        echo str_repeat('-', 60) . "\n";

        foreach ($certificates as $cert) {
            echo "Domain: {$cert['domain']}\n";
            echo "Issued: {$cert['issued']}\n";
            echo "Expires: {$cert['expires']}\n";
            echo str_repeat('-', 60) . "\n";
        }

        return 0;
    }

    private function issueCertificate(array $args): int
    {
        if (count($args) < 1) {
            echo "Usage: acme.php issue <domain> [additional-domains...]\n";
            return 1;
        }

        $domains = $args;
        $primaryDomain = array_shift($domains);

        if (!$this->loadAccount()) {
            echo "Error: No account found. Please register first.\n";
            return 1;
        }

        echo "Creating order for: " . implode(', ', array_merge([$primaryDomain], $domains)) . "\n";

        $orderResponse = $this->client->createOrder(array_merge([$primaryDomain], $domains));

        if ($orderResponse['status'] !== 201) {
            echo "Order creation failed: " . json_encode($orderResponse['body']) . "\n";
            return 1;
        }

        $orderUrl = $orderResponse['headers']['Location'] ?? $orderResponse['headers']['location'] ?? null;

        if (!$orderUrl) {
            echo "Error: No order URL in response\n";
            return 1;
        }

        $authorizations = $orderResponse['body']['authorizations'] ?? [];

        echo "Processing " . count($authorizations) . " authorizations...\n";

        $webRoot = $this->configPath . '/challenges';
        $handler = new FileSystemHttp01Handler($webRoot);

        foreach ($authorizations as $authzUrl) {
            if (!$this->processAuthorization($authzUrl, $handler)) {
                echo "Authorization failed for {$authzUrl}\n";
                return 1;
            }
        }

        echo "Generating CSR...\n";

        $keyPem = $this->client->getPrivateKey();
        $csr = AcmeClient::generateCsrPem(array_merge([$primaryDomain], $domains), $keyPem);
        $csrEncoded = AcmeClient::encodeCsr($csr);

        echo "Finalizing order...\n";

        $finalizeResponse = $this->client->getHttp()->post(
            $orderResponse['body']['finalize'],
            ['csr' => $csrEncoded],
            $this->client->getAccountKid(),
            $this->client->getPrivateKey()
        );

        if ($finalizeResponse['status'] !== 200) {
            echo "Finalization failed: " . json_encode($finalizeResponse['body']) . "\n";
            return 1;
        }

        echo "Waiting for certificate...\n";

        $maxWait = 60;
        $waited = 0;

        while ($waited < $maxWait) {
            $orderStatus = $this->client->getOrder($orderUrl);

            if ($orderStatus['body']['status'] === 'valid') {
                $certUrl = $orderStatus['body']['certificate'];

                $ch = curl_init($certUrl);
                curl_setopt_array($ch, [
                    CURLOPT_RETURNTRANSFER => true,
                    CURLOPT_TIMEOUT => 30,
                ]);
                $certPem = curl_exec($ch);
                curl_close($ch);

                if ($certPem) {
                    $this->storage->saveCertificate($primaryDomain, $certPem, $keyPem);

                    echo "Certificate saved for {$primaryDomain}\n";
                    return 0;
                }
            }

            sleep(1);
            $waited++;
        }

        echo "Certificate issuance timed out\n";
        return 1;
    }

    private function processAuthorization(string $authzUrl, FileSystemHttp01Handler $handler): bool
    {
        echo "Fetching authorization from {$authzUrl}\n";

        $authzResponse = $this->client->getAuthorization($authzUrl);

        if ($authzResponse['status'] !== 200) {
            return false;
        }

        $authzData = $authzResponse['body'];
        $identifier = $authzData['identifier'];

        echo "Authorizing domain: {$identifier['value']}\n";

        $challenges = $authzData['challenges'] ?? [];

        foreach ($challenges as $challengeData) {
            if ($challengeData['type'] !== 'http-01') {
                continue;
            }

            $challengeUrl = $challengeData['url'];
            $token = $challengeData['token'];

            $jwk = Crypto::getJwk($this->client->getKey());
            $keyAuth = $token . '.' . Crypto::getThumbprint($jwk);

            echo "Setting up HTTP-01 challenge...\n";

            if (!$handler->setup($token, $keyAuth)) {
                echo "Failed to setup challenge file\n";
                return false;
            }

            echo "Notifying ACME server challenge is ready...\n";

            $readyResponse = $this->client->challengeReady($challengeUrl);

            echo "Waiting for validation...\n";

            $maxWait = 60;
            $waited = 0;

            while ($waited < $maxWait) {
                sleep(1);
                $waited++;

                $statusResponse = $this->client->getAuthorization($authzUrl);
                $status = $statusResponse['body']['challenges'][0]['status'] ?? 'pending';

                if ($status === 'valid') {
                    echo "Challenge validated successfully!\n";
                    $handler->cleanup($token, $keyAuth);
                    return true;
                }

                if ($status === 'invalid') {
                    $error = $statusResponse['body']['challenges'][0]['error'] ?? 'Unknown error';
                    echo "Challenge failed: " . json_encode($error) . "\n";
                    $handler->cleanup($token, $keyAuth);
                    return false;
                }
            }
        }

        return false;
    }

    private function renewCertificate(array $args): int
    {
        $domain = $args[0] ?? null;

        if (!$domain) {
            echo "Usage: acme.php renew <domain>\n";
            return 1;
        }

        $certData = $this->storage->loadCertificate($domain);

        if (!$certData) {
            echo "No certificate found for {$domain}\n";
            return 1;
        }

        $cert = \Acme\Certificate::fromFiles($domain, $certData['cert'], $certData['key'], $certData['chain']);

        if (!$cert->needsRenewal()) {
            echo "Certificate for {$domain} does not need renewal (expires: {$cert->getExpiresAt()->format('Y-m-d')})\n";
            return 0;
        }

        echo "Certificate for {$domain} needs renewal, issuing new certificate...\n";

        return $this->issueCertificate(array_merge([$domain], $cert->getSans()));
    }

    private function revokeCertificate(array $args): int
    {
        $domain = $args[0] ?? null;

        if (!$domain) {
            echo "Usage: acme.php revoke <domain>\n";
            return 1;
        }

        if (!$this->loadAccount()) {
            echo "Error: No account found. Please register first.\n";
            return 1;
        }

        $certData = $this->storage->loadCertificate($domain);

        if (!$certData) {
            echo "No certificate found for {$domain}\n";
            return 1;
        }

        echo "Revoking certificate for {$domain}...\n";

        $response = $this->client->revokeCertificate($certData['cert']);

        if ($response['status'] === 200) {
            echo "Certificate revoked successfully!\n";
            return 0;
        }

        echo "Revocation failed: " . json_encode($response['body']) . "\n";
        return 1;
    }

    private function checkCertificate(array $args): int
    {
        $domain = $args[0] ?? null;

        if (!$domain) {
            echo "Usage: acme.php check <domain>\n";
            return 1;
        }

        $certData = $this->storage->loadCertificate($domain);

        if (!$certData) {
            echo "No certificate found for {$domain}\n";
            return 1;
        }

        $cert = \Acme\Certificate::fromFiles($domain, $certData['cert'], $certData['key'], $certData['chain']);

        echo "Certificate for {$domain}:\n";
        echo "  Issued: {$cert->getIssuedAt()->format('Y-m-d H:i:s')}\n";
        echo "  Expires: {$cert->getExpiresAt()->format('Y-m-d H:i:s')}\n";
        echo "  Days until expiry: {$cert->daysUntilExpiry()}\n";
        echo "  Expired: " . ($cert->isExpired() ? 'Yes' : 'No') . "\n";
        echo "  Needs renewal: " . ($cert->needsRenewal() ? 'Yes' : 'No') . "\n";

        return 0;
    }

    private function showStatus(): int
    {
        if (!$this->loadAccount()) {
            echo "No ACME account registered.\n";
            echo "Run 'acme.php register <email>' to create an account.\n";
            return 0;
        }

        echo "ACME Account Status:\n";
        echo "  Account ID: " . $this->client->getAccountKid() . "\n";

        $accountInfo = $this->client->getAccount();
        echo "  Status: " . ($accountInfo['body']['status'] ?? 'unknown') . "\n";

        $certs = $this->storage->listCertificates();
        echo "  Certificates: " . count($certs) . "\n";

        return 0;
    }

    private function loadAccount(): bool
    {
        $account = $this->storage->loadAccount();

        if (!$account) {
            return false;
        }

        $this->client->loadAccount($account['kid'], $account['privateKey']);
        return true;
    }

    private function showHelp(): int
    {
        echo "ACME PHP Client - Automated SSL Certificate Management\n";
        echo "\n";
        echo "Usage:\n";
        echo "  acme.php register <email>     Register a new ACME account\n";
        echo "  acme.php status               Show account status\n";
        echo "  acme.php list                 List all certificates\n";
        echo "  acme.php issue <domain>       Issue a new certificate\n";
        echo "  acme.php renew <domain>       Renew an existing certificate\n";
        echo "  acme.php revoke <domain>      Revoke a certificate\n";
        echo "  acme.php check <domain>       Check certificate details\n";
        echo "\n";
        echo "Examples:\n";
        echo "  acme.php register admin@example.com\n";
        echo "  acme.php issue example.com www.example.com\n";
        echo "  acme.php renew example.com\n";
        echo "  acme.php check example.com\n";

        return 0;
    }
}

$cli = new AcmeCli('/var/lib/acme/data');
exit($cli->run($argv));
