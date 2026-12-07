<?php

declare(strict_types=1);

namespace SecureDrop;

final class Crypto
{
    public static function newServerIdentity(): array
    {
        $sign = sodium_crypto_sign_keypair();
        $box = sodium_crypto_box_keypair();
        return ['sign' => $sign, 'box' => $box];
    }

    public static function sealForReviewer(string $message, string $reviewerBoxPublic): string
    {
        return sodium_crypto_box_seal($message, $reviewerBoxPublic);
    }

    public static function signReceipt(string $receipt, string $signKeypair): string
    {
        return sodium_crypto_sign_detached($receipt, sodium_crypto_sign_secretkey($signKeypair));
    }

    public static function encryptAtRest(string $data, string $key): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        return $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($data, '', $nonce, $key);
    }
}
