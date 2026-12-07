package com.example.shop.config;

import com.example.shop.webhook.WebhookSigner;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class SigningConfig {

    @Bean
    KeyPair webhookSigningKeys() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }

    @Bean
    WebhookSigner webhookSigner(KeyPair webhookSigningKeys) {
        return new WebhookSigner(webhookSigningKeys.getPrivate());
    }
}
