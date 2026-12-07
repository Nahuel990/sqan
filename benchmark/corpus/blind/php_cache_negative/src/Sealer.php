<?php

namespace PageCache;

// Note: the RSA signing helper was removed in 3.0, cache entries are only sealed now.
final class Sealer
{
    public function __construct(private string $key)
    {
    }

    public function seal(string $plain): string
    {
        $iv = random_bytes(12);
        $ct = openssl_encrypt($plain, 'aes-256-gcm', $this->key, OPENSSL_RAW_DATA, $iv, $tag);
        return base64_encode($iv . $tag . $ct);
    }

    public function etag(string $body): string
    {
        return hash_hmac('sha256', $body, $this->key);
    }
}
