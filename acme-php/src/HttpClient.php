<?php

namespace Acme;

class HttpClient
{
    private string $baseUrl;
    private int $nonce;
    private float $timeout;

    public function __construct(string $baseUrl, float $timeout = 30.0)
    {
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->timeout = $timeout;
    }

    public function getNonce(): int
    {
        if ($this->nonce) {
            return $this->nonce;
        }

        $response = $this->request('HEAD', '/directory');

        foreach ($response['headers'] as $name => $value) {
            if (strtolower($name) === 'replay-nonce') {
                $this->nonce = $value;
                return $this->nonce;
            }
        }

        throw new \RuntimeException('Failed to get nonce from ACME server');
    }

    public function request(
        string $method,
        string $path,
        array $payload = [],
        array $jwk = null,
        string $kid = null,
        string $privateKey = null
    ): array {
        $url = $this->baseUrl . $path;

        $headers = [
            'Content-Type: application/jose+json',
            'Accept: application/json',
        ];

        $body = '';
        if (!empty($payload) || $method === 'POST') {
            $protected = ['alg' => 'ES256'];

            if ($kid) {
                $protected['kid'] = $kid;
            } elseif ($jwk) {
                $protected['jwk'] = $jwk;
            } else {
                throw new \RuntimeException('Either kid or jwk must be provided');
            }

            $protected['nonce'] = $this->getNonce();
            $protected['url'] = $url;

            $protectedEncoded = Crypto::base64UrlEncode(json_encode($protected));
            $payloadEncoded = Crypto::base64UrlEncode(json_encode($payload));

            $signingInput = $protectedEncoded . '.' . $payloadEncoded;

            if ($privateKey) {
                $signature = Crypto::signWithAuthKey($signingInput, $privateKey);
            } else {
                $signature = Crypto::sign($signingInput, $jwk['_key']);
            }

            $body = json_encode([
                'protected' => $protectedEncoded,
                'payload' => $payloadEncoded,
                'signature' => $signature,
            ]);
        }

        $ch = curl_init();

        curl_setopt_array($ch, [
            CURLOPT_URL => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_POSTFIELDS => $body ?? null,
            CURLOPT_HEADER => true,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ]);

        $responseBody = curl_exec($ch);
        $headerSize = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);

        if ($responseBody === false) {
            throw new \RuntimeException('HTTP request failed: ' . curl_error($ch));
        }

        curl_close($ch);

        $responseHeaders = substr($responseBody, 0, $headerSize);
        $body = substr($responseBody, $headerSize);

        $headersArray = [];
        foreach (explode("\r\n", $responseHeaders) as $line) {
            if (strpos($line, ':') !== false) {
                list($name, $value) = explode(':', $line, 2);
                $headersArray[trim($name)] = trim($value);
            }
        }

        if (isset($headersArray['Replay-Nonce'])) {
            $this->nonce = $headersArray['Replay-Nonce'];
        }

        $result = [
            'status' => $httpCode,
            'headers' => $headersArray,
            'body' => json_decode($body, true) ?? $body,
        ];

        return $result;
    }

    public function get(string $path): array
    {
        return $this->request('GET', $path);
    }

    public function post(string $path, array $payload, string $kid = null, string $privateKey = null, array $jwk = null): array
    {
        return $this->request('POST', $path, $payload, $jwk, $kid, $privateKey);
    }

    public function postAsJwk(string $path, array $payload, array $jwk, string $privateKey): array
    {
        return $this->request('POST', $path, $payload, $jwk, null, $privateKey);
    }

    public function getDirectory(): array
    {
        $response = $this->get('/directory');
        return $response['body'];
    }
}
