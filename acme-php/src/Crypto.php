<?php

namespace Acme;

class Crypto
{
    public static function generateEcKey(int $keySize = 256): \OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_new([
            'curve_name' => $keySize >= 384 ? 'prime384v1' : 'prime256v1',
            'private_key_bits' => $keySize,
            'private_key_type' => OPENSSL_KEYTYPE_EC,
        ]);

        if (!$key) {
            throw new \RuntimeException('Failed to generate EC key: ' . openssl_error_string());
        }

        return $key;
    }

    public static function generateRsaKey(int $keySize = 2048): \OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_new([
            'private_key_bits' => $keySize,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);

        if (!$key) {
            throw new \RuntimeException('Failed to generate RSA key: ' . openssl_error_string());
        }

        return $key;
    }

    public static function exportPrivateKey(\OpenSSLAsymmetricKey $key): string
    {
        openssl_pkey_export($key, $privateKey);
        return $privateKey;
    }

    public static function exportPublicKey(\OpenSSLAsymmetricKey $key): string
    {
        $details = openssl_pkey_get_details($key);
        return $details['key'];
    }

    public static function getJwk(\OpenSSLAsymmetricKey $key): array
    {
        $details = openssl_pkey_get_details($key);

        if ($details['type'] !== OPENSSL_KEYTYPE_EC) {
            throw new \RuntimeException('Only EC keys are supported for JWK');
        }

        $curve = $details['curve'] ?? 'prime256v1';
        $curveMap = [
            'prime256v1' => 'P-256',
            'secp384r1' => 'P-384',
            'secp521r1' => 'P-521',
        ];

        return [
            'kty' => 'EC',
            'crv' => $curveMap[$curve] ?? 'P-256',
            'x' => self::base64UrlEncode($details['ec']['x']),
            'y' => self::base64UrlEncode($details['ec']['y']),
        ];
    }

    public static function sign(string $payload, \OpenSSLAsymmetricKey $key, string $algorithm = 'sha256'): string
    {
        $signature = '';
        $success = openssl_sign($payload, $signature, $key, $algorithm);

        if (!$success) {
            throw new \RuntimeException('Failed to sign payload: ' . openssl_error_string());
        }

        return self::base64UrlEncode($signature);
    }

    public static function signWithAuthKey(string $payload, string $privateKey): string
    {
        $key = openssl_pkey_get_private($privateKey);
        if (!$key) {
            throw new \RuntimeException('Invalid private key');
        }

        $signature = '';
        $success = openssl_sign($payload, $signature, $key, OPENSSL_ALGO_SHA256);

        if (!$success) {
            throw new \RuntimeException('Failed to sign payload: ' . openssl_error_string());
        }

        return self::base64UrlEncode($signature);
    }

    public static function verify(string $payload, string $signature, string $publicKey): bool
    {
        $key = openssl_pkey_get_public($publicKey);
        if (!$key) {
            throw new \RuntimeException('Invalid public key');
        }

        return openssl_verify($payload, self::base64UrlDecode($signature), $key, OPENSSL_ALGO_SHA256) === 1;
    }

    public static function getThumbprint(array $jwk): string
    {
        $canonical = json_encode($jwk, JSON_UNESCAPED_SLASHES);
        return self::base64UrlEncode(hash('sha256', $canonical, true));
    }

    public static function generateCsr(array $domains, \OpenSSLAsymmetricKey $key): string
    {
        $config = [
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'req_extensions' => 'v3_req',
        ];

        $csrConfig = [
            'req_extensions' => 'v3_req',
        ];

        $dn = [
            'commonName' => $domains[0],
        ];

        $csr = openssl_csr_new($dn, $key, $csrConfig);
        if (!$csr) {
            throw new \RuntimeException('Failed to generate CSR: ' . openssl_error_string());
        }

        openssl_csr_export($csr, $csrString);
        return $csrString;
    }

    public static function signCsr(string $csr, string $caCert, string $caKey, int $days = 90): string
    {
        $cert = openssl_csr_sign($csr, $caCert, $caKey, $days, [
            'digest_alg' => 'sha256',
        ]);

        if (!$cert) {
            throw new \RuntimeException('Failed to sign CSR: ' . openssl_error_string());
        }

        openssl_x509_export($cert, $certString);
        return $certString;
    }

    public static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $data): string
    {
        $padding = strlen($data) % 4;
        if ($padding) {
            $data .= str_repeat('=', 4 - $padding);
        }
        return base64_decode(strtr($data, '-_', '+/'));
    }

    public static function decodePem(string $pem): string
    {
        $lines = explode("\n", trim($pem));
        $encoded = implode('', array_filter($lines, function ($line) {
            return strpos($line, '-----') === false;
        }));
        return self::base64UrlDecode($encoded);
    }

    public static function encodePem(string $data, string $type): string
    {
        $encoded = self::base64UrlEncode($data);
        $chunked = chunk_split($encoded, 64, "\n");
        return "-----BEGIN {$type}-----\n" . trim($chunked) . "\n-----END {$type}-----\n";
    }
}
