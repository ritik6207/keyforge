package com.keyforge.app.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class AsymmetricKeyFactoryTest {

    private final AsymmetricKeyFactory factory = new AsymmetricKeyFactory();

    @Test
    void generatesRs256KeyPairWithPemAndJwk() {
        var pair = factory.generate(AsymmetricAlgorithm.RS256, 2048);
        assertEquals(AsymmetricAlgorithm.RS256, pair.algorithm());
        assertEquals(2048, pair.bits());
        assertTrue(pair.privateKeyPem().startsWith("-----BEGIN PRIVATE KEY-----"));
        assertTrue(pair.publicKeyPem().startsWith("-----BEGIN PUBLIC KEY-----"));
        assertEquals("RSA", pair.publicJwk().get("kty"));
        assertEquals("RS256", pair.publicJwk().get("alg"));
        assertTrue(pair.toString().contains("<redacted>"));
        assertFalse(pair.toString().contains(pair.privateKeyPem()));
    }

    @Test
    void generatesEs256KeyPairWithP256Jwk() {
        var pair = factory.generate(AsymmetricAlgorithm.ES256, null);
        assertEquals(AsymmetricAlgorithm.ES256, pair.algorithm());
        assertEquals(256, pair.bits());
        assertTrue(pair.privateKeyPem().startsWith("-----BEGIN PRIVATE KEY-----"));
        assertTrue(pair.publicKeyPem().startsWith("-----BEGIN PUBLIC KEY-----"));
        assertEquals("EC", pair.publicJwk().get("kty"));
        assertEquals("P-256", pair.publicJwk().get("crv"));
        assertEquals("ES256", pair.publicJwk().get("alg"));
    }

    @Test
    void rejectsUnsupportedKeySizes() {
        assertThrows(IllegalArgumentException.class, () -> factory.generate(AsymmetricAlgorithm.RS256, 1024));
        assertThrows(IllegalArgumentException.class, () -> factory.generate(AsymmetricAlgorithm.ES256, 384));
    }
}
