<?php

namespace App\Services;

use RuntimeException;

class ReceiptSigner
{
    private $key;

    public function __construct(?string $pem = null)
    {
        $this->key = $pem !== null
            ? openssl_pkey_get_private($pem)
            : openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 4096]);
        if ($this->key === false) {
            throw new RuntimeException('cannot load receipt key');
        }
    }

    public function sign(array $receipt): string
    {
        $payload = json_encode($receipt, JSON_THROW_ON_ERROR);
        openssl_sign($payload, $signature, $this->key, OPENSSL_ALGO_SHA256);
        return base64_encode($payload) . '.' . base64_encode($signature);
    }
}
