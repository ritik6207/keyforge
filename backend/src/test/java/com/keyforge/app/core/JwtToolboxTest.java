package com.keyforge.app.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class JwtToolboxTest {

    private final JwtToolbox toolbox = new JwtToolbox();
    private final AsymmetricKeyFactory asymmetricFactory = new AsymmetricKeyFactory();

    @Test
    void signsDecodesAndVerifiesHmacAlgorithms() {
        byte[] secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .getBytes(StandardCharsets.UTF_8);
        byte[] wrongSecret = "wrong-secret-0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);

        for (JwtAlgorithm alg : JwtAlgorithm.values()) {
            String header = "{\"alg\":\"" + alg.name() + "\",\"typ\":\"JWT\"}";
            String payload = "{\"sub\":\"user-42\",\"role\":\"admin\"}";
            String token = toolbox.signHmac(header, payload, alg, secret);

            var decoded = toolbox.decode(token);
            assertEquals(header, decoded.headerJson());
            assertEquals(payload, decoded.payloadJson());
            assertTrue(toolbox.verifyHmac(token, alg, secret));
            assertFalse(toolbox.verifyHmac(token, alg, wrongSecret));
        }
    }

    @Test
    void signsAndVerifiesRs256AndEs256Tokens() {
        for (AsymmetricAlgorithm alg : AsymmetricAlgorithm.values()) {
            var pair = asymmetricFactory.generate(alg, null);
            var otherPair = asymmetricFactory.generate(alg, null);
            String header = "{\"alg\":\"" + alg.name() + "\",\"typ\":\"JWT\"}";
            String payload = "{\"sub\":\"service-a\",\"exp\":4102444800}";

            String token = toolbox.signAsymmetric(header, payload, alg, pair.privateKeyPem());
            assertTrue(toolbox.verifyAsymmetric(token, alg, pair.publicKeyPem()));
            assertFalse(toolbox.verifyAsymmetric(token, alg, otherPair.publicKeyPem()));
        }
    }

    @Test
    void rejectsMalformedTokens() {
        assertThrows(IllegalArgumentException.class, () -> toolbox.decode("only-two.parts"));
        assertThrows(IllegalArgumentException.class, () -> toolbox.decode(""));
        assertThrows(IllegalArgumentException.class, () -> toolbox.decode("!!!.@@@.###"));
    }
}
