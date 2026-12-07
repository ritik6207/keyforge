package com.keyforge.app.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class SecretKeyFactoryTest {

    private final SecretKeyFactory factory = new SecretKeyFactory();

    @ParameterizedTest
    @EnumSource(KeyType.class)
    void everySizeMeetsRequestedStrength(KeyType type) {
        for (int bits = 32; bits <= 512; bits += 8) {
            var result = factory.generate(bits, type);
            assertTrue(result.entropyBits() >= bits);
            assertTrue(result.key().getBytes(StandardCharsets.UTF_8).length * 8 >= bits);
        }
    }

    @Test
    void usesOnlyTheDeclaredAlphabet() {
        for (int i = 0; i < 200; i++) {
            assertTrue(factory.generate(512, KeyType.ALPHANUMERIC).key().matches("[A-Za-z0-9]+"));
            assertTrue(factory.generate(512, KeyType.SYMBOLS).key().chars()
                    .allMatch(c -> SecretKeyFactory.SYMBOLS.indexOf(c) >= 0));
        }
    }

    @Test
    void base64UrlDecodesToExactByteCount() {
        var key = factory.generate(384, KeyType.BASE64URL).key();
        assertEquals(48, Base64.getUrlDecoder().decode(key).length);
    }

    @Test
    void keysDifferAndAreRedactedInLogs() {
        var first = factory.generate(256, KeyType.SYMBOLS);
        assertNotEquals(first.key(), factory.generate(256, KeyType.SYMBOLS).key());
        assertTrue(first.toString().contains("<redacted>"));
    }

    @Test
    void rejectsInvalidSizes() {
        for (int bits : new int[] {0, 24, 33, 520}) {
            assertThrows(IllegalArgumentException.class, () -> factory.generate(bits, KeyType.SYMBOLS));
        }
    }

    @Test
    void generatesDistinctBatchKeys() {
        var batch = factory.generateBatch(256, KeyType.ALPHANUMERIC, 3);
        assertEquals(3, batch.size());
        assertNotEquals(batch.get(0).key(), batch.get(1).key());
        assertNotEquals(batch.get(1).key(), batch.get(2).key());
        assertThrows(IllegalArgumentException.class, () -> factory.generateBatch(256, KeyType.ALPHANUMERIC, 0));
        assertThrows(IllegalArgumentException.class, () -> factory.generateBatch(256, KeyType.ALPHANUMERIC, 21));
    }
}
