<?php

namespace Acme\ChallengeHandler;

class CloudflareDns01Handler extends Dns01Handler
{
    private string $apiToken;

    public function __construct(string $domain, string $apiToken)
    {
        parent::__construct($domain);
        $this->apiToken = $apiToken;
    }

    public function setup(string $token, string $keyAuthorization): bool
    {
        $txtValue = $this->computeTxtValue($keyAuthorization);
        $recordName = $this->getTxtRecordName($token);

        $zoneId = $this->getZoneId();

        if (!$zoneId) {
            return false;
        }

        $response = $this->apiRequest('POST', "zones/{$zoneId}/dns_records", [
            'type' => 'TXT',
            'name' => $recordName,
            'content' => $txtValue,
            'ttl' => 120,
        ]);

        return isset($response['result']['id']);
    }

    public function cleanup(string $token, string $keyAuthorization): bool
    {
        $txtValue = $this->computeTxtValue($keyAuthorization);
        $recordName = $this->getTxtRecordName($token);

        $records = $this->findTxtRecords($recordName, $txtValue);

        foreach ($records as $record) {
            $this->apiRequest('DELETE', "zones/{$record['zone_id']}/dns_records/{$record['id']}");
        }

        return true;
    }

    private function getZoneId(): ?string
    {
        $response = $this->apiRequest('GET', 'zones', [
            'name' => $this->domain,
        ]);

        if (empty($response['result'])) {
            return null;
        }

        return $response['result'][0]['id'];
    }

    private function findTxtRecords(string $name, string $content): array
    {
        $zoneId = $this->getZoneId();
        if (!$zoneId) {
            return [];
        }

        $response = $this->apiRequest('GET', "zones/{$zoneId}/dns_records", [
            'type' => 'TXT',
            'name' => $name,
            'content' => $content,
        ]);

        return $response['result'] ?? [];
    }

    private function apiRequest(string $method, string $endpoint, array $data = []): array
    {
        $ch = curl_init();

        $url = "https://api.cloudflare.com/client/v4/" . $endpoint;

        if ($method === 'GET' && !empty($data)) {
            $url .= '?' . http_build_query($data);
        }

        $headers = [
            'Authorization: Bearer ' . $this->apiToken,
            'Content-Type: application/json',
        ];

        curl_setopt_array($ch, [
            CURLOPT_URL => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_POSTFIELDS => $method !== 'GET' ? json_encode($data) : null,
        ]);

        $responseBody = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);

        curl_close($ch);

        return json_decode($responseBody, true) ?? ['result' => null];
    }
}
