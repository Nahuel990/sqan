<?php

namespace Gateway;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

final class TokenIssuer
{
    public function __construct(private string $privatePem, private string $publicPem)
    {
    }

    public function issue(string $partnerId): string
    {
        $now = time();
        return JWT::encode(['sub' => $partnerId, 'iat' => $now, 'exp' => $now + 600], $this->privatePem, 'ES256');
    }

    public function check(string $token): object
    {
        return JWT::decode($token, new Key($this->publicPem, 'ES256'));
    }
}
