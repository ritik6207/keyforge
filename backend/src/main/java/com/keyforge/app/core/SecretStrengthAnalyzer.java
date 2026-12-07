package com.keyforge.app.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** Framework-free secret strength and predictability analyzer. Never logs or stores input secrets. */
public final class SecretStrengthAnalyzer {

    public enum SecretEncoding {
        UTF8,
        BASE64URL
    }

    public enum IssueSeverity {
        CRITICAL,
        WARNING,
        INFO
    }

    private static final Set<String> COMMON_WEAK_SECRETS = Set.of(
            "secret", "mysecret", "my-secret", "jwt-secret", "jwt_secret", "jwtsecret",
            "password", "password123", "123456", "12345678", "123456789", "1234567890",
            "abc123", "abcd1234", "qwerty", "letmein", "admin", "changeme", "change-me",
            "default", "dev", "test", "supersecret", "super-secret", "topsecret",
            "your-256-bit-secret", "your-secret-key", "secretkey", "secret-key",
            "keyforge", "shhhhh", "hello"
    );

    private static final List<String> COMMON_TOKENS = List.of(
            "secret", "password", "changeme", "qwerty", "admin", "letmein", "default", "123456", "jwt"
    );

    private static final Pattern REPEATED_CHAR = Pattern.compile("(.)\\1{3,}");
    private static final Pattern REPEATED_CHUNK = Pattern.compile("(.{2,6})\\1{2,}");
    private static final String KEYBOARD_ROW = "qwertyuiopasdfghjklzxcvbnm";

    public StrengthReport analyze(String secret, SecretEncoding encoding) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalArgumentException("secret must not be blank");
        }
        SecretEncoding effectiveEncoding = encoding == null ? SecretEncoding.UTF8 : encoding;
        byte[] bytes = decodeSecretBytes(secret, effectiveEncoding);
        int bitLength = bytes.length * 8;
        String trimmed = secret.trim();
        int charCount = secret.length();
        int uniqueChars = countUniqueChars(secret);
        double shannonPerChar = shannonEntropyPerChar(secret);
        double rawShannonBits = effectiveEncoding == SecretEncoding.BASE64URL
                ? Math.max(shannonEntropyPerByte(bytes) * bytes.length, shannonEntropyPerChar(trimmed) * trimmed.length())
                : shannonPerChar * charCount;

        var issues = new ArrayList<StrengthIssue>();
        boolean predictable = false;
        double effectiveEntropy = Math.min(bitLength, rawShannonBits);

        if (bitLength < 128) {
            issues.add(new StrengthIssue(
                    "TOO_SHORT_CRITICAL",
                    IssueSeverity.CRITICAL,
                    "Only " + bitLength + " bits (" + bytes.length + " bytes). Too short for cryptographic signing."));
        } else if (bitLength < 256) {
            issues.add(new StrengthIssue(
                    "TOO_SHORT_JWT",
                    IssueSeverity.WARNING,
                    bitLength + " bits is below the 256-bit minimum required for HS256 (RFC 7518)."));
        }

        String normalized = trimmed.toLowerCase(Locale.ROOT);
        if (COMMON_WEAK_SECRETS.contains(normalized) || containsWeakToken(normalized)) {
            predictable = true;
            effectiveEntropy = Math.min(effectiveEntropy, 32);
            issues.add(new StrengthIssue(
                    "COMMON_SECRET",
                    IssueSeverity.CRITICAL,
                    "Contains or matches a commonly guessed placeholder or default secret."));
        }

        if (REPEATED_CHAR.matcher(secret).find() || REPEATED_CHUNK.matcher(secret).find()) {
            predictable = true;
            effectiveEntropy *= 0.55;
            issues.add(new StrengthIssue(
                    "REPEATED_PATTERN",
                    IssueSeverity.WARNING,
                    "Contains repeated characters or repeating patterns that reduce effective randomness."));
        }

        if (hasSequentialRun(normalized, 4)) {
            predictable = true;
            effectiveEntropy *= 0.65;
            issues.add(new StrengthIssue(
                    "SEQUENTIAL_PATTERN",
                    IssueSeverity.WARNING,
                    "Contains sequential characters or keyboard runs (for example 1234, abcd or qwer)."));
        }

        if (effectiveEncoding == SecretEncoding.UTF8 && charCount >= 8) {
            double uniqueRatio = (double) uniqueChars / charCount;
            if (uniqueRatio < 0.35) {
                predictable = true;
                effectiveEntropy *= 0.7;
                issues.add(new StrengthIssue(
                        "LOW_VARIETY",
                        IssueSeverity.WARNING,
                        "Low character diversity (" + uniqueChars + " unique characters across " + charCount + ")."));
            }
            if (isOnlyDigits(secret)) {
                predictable = true;
                effectiveEntropy = Math.min(effectiveEntropy, charCount * 3.32);
                issues.add(new StrengthIssue(
                        "DIGITS_ONLY",
                        IssueSeverity.WARNING,
                        "Digits-only secrets carry ~3.32 bits per character instead of full random byte entropy."));
            } else if (isOnlySingleCaseLetters(secret)) {
                issues.add(new StrengthIssue(
                        "SINGLE_CASE_LETTERS",
                        IssueSeverity.INFO,
                        "Single-case letters only; mixing upper, lower, digits and symbols increases density."));
            } else if (isOnlyHex(secret) && bitLength < 512) {
                issues.add(new StrengthIssue(
                        "HEX_ENCODED",
                        IssueSeverity.INFO,
                        "Hexadecimal characters hold 4 bits per character (use 64 hex chars for 256 bits)."));
            }
        }

        int estimatedEntropyBits = Math.max(0, (int) Math.floor(effectiveEntropy));
        int effectiveScoreBits = predictable
                ? Math.min(estimatedEntropyBits, 96)
                : Math.min(bitLength, Math.max(estimatedEntropyBits, bitLength / 2));
        if (!predictable && rawShannonBits >= bitLength * 0.6) {
            effectiveScoreBits = bitLength;
        }

        String label;
        int level;
        if (predictable || bitLength < 128 || estimatedEntropyBits < 96) {
            label = "Weak";
            level = 1;
        } else if (bitLength < 256 || estimatedEntropyBits < 180) {
            label = "Moderate";
            level = 2;
        } else if (effectiveScoreBits < 384) {
            label = "Strong";
            level = 3;
        } else {
            label = "Very strong";
            level = 4;
        }

        if (issues.isEmpty()) {
            issues.add(new StrengthIssue(
                    "LOOKS_RANDOM",
                    IssueSeverity.INFO,
                    "No obvious predictability patterns detected and length meets HS256 requirements."));
        }

        var compatible = new ArrayList<String>();
        if (!predictable && estimatedEntropyBits >= 160) {
            for (JwtAlgorithm alg : JwtAlgorithm.values()) {
                if (bitLength >= alg.minimumBits()) {
                    compatible.add(alg.name());
                }
            }
        }

        return new StrengthReport(
                bytes.length,
                bitLength,
                charCount,
                uniqueChars,
                estimatedEntropyBits,
                label,
                level,
                predictable,
                List.copyOf(issues),
                List.copyOf(compatible));
    }

    public static byte[] decodeSecretBytes(String secret, SecretEncoding encoding) {
        if (encoding == SecretEncoding.BASE64URL) {
            String trimmed = secret.trim();
            try {
                return Base64.getUrlDecoder().decode(trimmed);
            } catch (IllegalArgumentException ex) {
                throw new IllegalArgumentException("Secret is not valid Base64URL", ex);
            }
        }
        return secret.getBytes(StandardCharsets.UTF_8);
    }

    private static boolean containsWeakToken(String normalized) {
        if (normalized.length() > 48) {
            return false;
        }
        for (String token : COMMON_TOKENS) {
            if (normalized.contains(token) && normalized.length() <= token.length() + 12) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasSequentialRun(String s, int runLength) {
        if (s.length() < runLength) {
            return false;
        }
        int asc = 1;
        int desc = 1;
        for (int i = 1; i < s.length(); i++) {
            char prev = s.charAt(i - 1);
            char curr = s.charAt(i);
            boolean alphanumericPair = Character.isLetterOrDigit(prev) && Character.isLetterOrDigit(curr);
            if (alphanumericPair && curr - prev == 1) {
                asc++;
                desc = 1;
            } else if (alphanumericPair && prev - curr == 1) {
                desc++;
                asc = 1;
            } else {
                asc = 1;
                desc = 1;
            }
            if (asc >= runLength || desc >= runLength) {
                return true;
            }
        }
        for (int i = 0; i <= KEYBOARD_ROW.length() - runLength; i++) {
            String slice = KEYBOARD_ROW.substring(i, i + runLength);
            if (s.contains(slice) || s.contains(new StringBuilder(slice).reverse().toString())) {
                return true;
            }
        }
        return false;
    }

    private static int countUniqueChars(String s) {
        var set = new HashSet<Character>();
        for (int i = 0; i < s.length(); i++) {
            set.add(s.charAt(i));
        }
        return set.size();
    }

    private static double shannonEntropyPerChar(String s) {
        var counts = new HashMap<Character, Integer>();
        for (int i = 0; i < s.length(); i++) {
            counts.merge(s.charAt(i), 1, Integer::sum);
        }
        double entropy = 0.0;
        int len = s.length();
        for (int count : counts.values()) {
            double p = (double) count / len;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }

    private static double shannonEntropyPerByte(byte[] bytes) {
        if (bytes.length == 0) {
            return 0.0;
        }
        int[] counts = new int[256];
        for (byte b : bytes) {
            counts[b & 0xFF]++;
        }
        double entropy = 0.0;
        for (int count : counts) {
            if (count > 0) {
                double p = (double) count / bytes.length;
                entropy -= p * (Math.log(p) / Math.log(2));
            }
        }
        return entropy;
    }

    private static boolean isOnlyDigits(String s) {
        return s.chars().allMatch(Character::isDigit);
    }

    private static boolean isOnlySingleCaseLetters(String s) {
        return s.chars().allMatch(Character::isLowerCase) || s.chars().allMatch(Character::isUpperCase);
    }

    private static boolean isOnlyHex(String s) {
        return s.matches("[0-9a-fA-F]+");
    }

    public record StrengthIssue(String code, IssueSeverity severity, String message) {
    }

    public record StrengthReport(
            int byteLength,
            int bitLength,
            int characterCount,
            int uniqueCharacters,
            int estimatedEntropyBits,
            String label,
            int level,
            boolean predictable,
            List<StrengthIssue> issues,
            List<String> compatibleAlgorithms) {
    }
}
