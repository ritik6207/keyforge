package com.keyforge.app.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class PqcToolboxTest {

    private final PqcToolbox toolbox = new PqcToolbox();

    @Test
    void generatesMlKemKeyPairsAndRoundTripsSharedSecret() {
        for (PqcAlgorithm alg : new PqcAlgorithm[] {
                PqcAlgorithm.ML_KEM_512, PqcAlgorithm.ML_KEM_768, PqcAlgorithm.ML_KEM_1024}) {
            var pair = toolbox.generateKeyPair(alg);
            assertTrue(pair.publicKeyPem().startsWith("-----BEGIN PUBLIC KEY-----"));
            assertTrue(pair.privateKeyPem().startsWith("-----BEGIN PRIVATE KEY-----"));
            assertTrue(pair.toString().contains("<redacted>"));
            assertFalse(pair.toString().contains("BEGIN PRIVATE KEY"));

            var encapsulated = toolbox.encapsulate(alg, pair.publicKeyPem());
            assertEquals(32, encapsulated.sharedSecretBytes());
            assertTrue(encapsulated.ciphertextBytes() > 0);
            assertTrue(encapsulated.toString().contains("<redacted>"));

            var decapsulated = toolbox.decapsulate(alg, pair.privateKeyPem(), encapsulated.ciphertext());
            assertEquals(encapsulated.sharedSecret(), decapsulated.sharedSecret());

            var otherPair = toolbox.generateKeyPair(alg);
            var mismatched = toolbox.decapsulate(alg, otherPair.privateKeyPem(), encapsulated.ciphertext());
            assertNotEquals(encapsulated.sharedSecret(), mismatched.sharedSecret());
        }
    }

    @Test
    void generatesMlDsaAndSlhDsaKeyPairsAndSignsAndVerifies() {
        String message = "{\"sub\":\"user-1\",\"pqc\":true}";
        for (PqcAlgorithm alg : new PqcAlgorithm[] {
                PqcAlgorithm.ML_DSA_44,
                PqcAlgorithm.ML_DSA_65,
                PqcAlgorithm.ML_DSA_87,
                PqcAlgorithm.SLH_DSA_SHA2_128F,
                PqcAlgorithm.SLH_DSA_SHA2_192F,
                PqcAlgorithm.SLH_DSA_SHA2_256F}) {
            var pair = toolbox.generateKeyPair(alg);
            var sig = toolbox.signMessage(alg, pair.privateKeyPem(), message);
            assertTrue(sig.signatureBytes() > 0);
            assertTrue(toolbox.verifyMessage(alg, pair.publicKeyPem(), message, sig.signature()));
            assertFalse(toolbox.verifyMessage(alg, pair.publicKeyPem(), message + "!", sig.signature()));
        }
    }

    @Test
    void rejectsWrongAlgorithmFamilyOperations() {
        var kemPair = toolbox.generateKeyPair(PqcAlgorithm.ML_KEM_768);
        assertThrows(IllegalArgumentException.class,
                () -> toolbox.signMessage(PqcAlgorithm.ML_KEM_768, kemPair.privateKeyPem(), "hello"));

        var sigPair = toolbox.generateKeyPair(PqcAlgorithm.ML_DSA_65);
        assertThrows(IllegalArgumentException.class,
                () -> toolbox.encapsulate(PqcAlgorithm.ML_DSA_65, sigPair.publicKeyPem()));
    }
}
