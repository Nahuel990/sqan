<?php

namespace Gateway;

final class KeyService
{
    private const DEVICE_CURVE = 'prime256v1';

    public function newPartnerKey(int $bits = 3072): \OpenSSLAsymmetricKey
    {
        return openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => $bits,
        ]);
    }

    public function newDeviceKey(): \OpenSSLAsymmetricKey
    {
        return openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => self::DEVICE_CURVE,
        ]);
    }

    public function sealForPartner(string $data, string $partnerPem): string
    {
        $pub = openssl_pkey_get_public($partnerPem);
        if (!openssl_public_encrypt($data, $out, $pub, OPENSSL_PKCS1_OAEP_PADDING)) {
            throw new \RuntimeException(openssl_error_string() ?: 'encrypt failed');
        }
        return base64_encode($out);
    }
}
