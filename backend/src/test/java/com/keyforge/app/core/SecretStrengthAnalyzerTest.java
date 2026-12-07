package com.keyforge.app.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.keyforge.app.core.SecretStrengthAnalyzer.SecretEncoding;
import org.junit.jupiter.api.Test;

class SecretStrengthAnalyzerTest {

    private final SecretStrengthAnalyzer analyzer = new SecretStrengthAnalyzer();
    private final SecretKeyFactory keyFactory = new SecretKeyFactory();

    @Test
    void flagsShortAndCommonPredictableSecrets() {
        var shortReport = analyzer.analyze("abc123", SecretEncoding.UTF8);
        assertEquals("Weak", shortReport.label());
        assertTrue(shortReport.predictable());
        assertTrue(shortReport.issues().stream().anyMatch(i -> i.code().equals("TOO_SHORT_CRITICAL")));
        assertTrue(shortReport.compatibleAlgorithms().isEmpty());

        var commonReport = analyzer.analyze("your-256-bit-secret", SecretEncoding.UTF8);
        assertEquals("Weak", commonReport.label());
        assertTrue(commonReport.predictable());
        assertTrue(commonReport.issues().stream().anyMatch(i -> i.code().equals("COMMON_SECRET")));

        var repeatedReport = analyzer.analyze("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SecretEncoding.UTF8);
        assertEquals("Weak", repeatedReport.label());
        assertTrue(repeatedReport.predictable());
        assertTrue(repeatedReport.issues().stream().anyMatch(i -> i.code().equals("REPEATED_PATTERN")));
    }

    @Test
    void evaluatesGeneratedStrongSecretsAccurately() {
        var generated256 = keyFactory.generate(256, KeyType.ALPHANUMERIC).key();
        var report256 = analyzer.analyze(generated256, SecretEncoding.UTF8);
        assertFalse(report256.predictable());
        assertTrue(report256.bitLength() >= 256);
        assertTrue(report256.level() >= 3);
        assertTrue(report256.compatibleAlgorithms().contains("HS256"));

        var generated512B64 = keyFactory.generate(512, KeyType.BASE64URL).key();
        var report512 = analyzer.analyze(generated512B64, SecretEncoding.BASE64URL);
        assertEquals(512, report512.bitLength());
        assertEquals("Very strong", report512.label());
        assertTrue(report512.compatibleAlgorithms().contains("HS512"));
    }

    @Test
    void rejectsInvalidBase64UrlAndBlankInput() {
        assertThrows(IllegalArgumentException.class, () -> analyzer.analyze("   ", SecretEncoding.UTF8));
        assertThrows(IllegalArgumentException.class, () -> analyzer.analyze("not valid base64url!!", SecretEncoding.BASE64URL));
    }
}
