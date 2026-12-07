package com.keyforge.app.core;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/** Framework-free key generation. Thread safe. Generated keys are never stored or logged. */
public final class SecretKeyFactory {

    static final String ALPHANUMERIC =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    // Quotes, backslash, backtick and '$' are left out so keys paste safely
    // into .env files, YAML and Spring property placeholders.
    public static final String SYMBOLS = ALPHANUMERIC + "!#%&()*+,-./:;<=>?@[]^_{|}~";

    public static final int MIN_BITS = 32;
    public static final int MAX_BITS = 512;
    public static final int MAX_BATCH_SIZE = 20;

    private final SecureRandom random = new SecureRandom();

    public GeneratedKey generate(int bits, KeyType type) {
        if (bits < MIN_BITS || bits > MAX_BITS || bits % 8 != 0) {
            throw new IllegalArgumentException("bits must be a multiple of 8 between 32 and 512");
        }
        return switch (type) {
            case ALPHANUMERIC -> fromAlphabet(bits, ALPHANUMERIC);
            case SYMBOLS -> fromAlphabet(bits, SYMBOLS);
            case BASE64URL -> fromBytes(bits);
        };
    }

    public List<GeneratedKey> generateBatch(int bits, KeyType type, int count) {
        if (count < 1 || count > MAX_BATCH_SIZE) {
            throw new IllegalArgumentException("count must be between 1 and " + MAX_BATCH_SIZE);
        }
        var keys = new ArrayList<GeneratedKey>(count);
        for (int i = 0; i < count; i++) {
            keys.add(generate(bits, type));
        }
        return List.copyOf(keys);
    }

    private GeneratedKey fromAlphabet(int bits, String alphabet) {
        double bitsPerChar = Math.log(alphabet.length()) / Math.log(2);
        int length = (int) Math.ceil(bits / bitsPerChar);
        var key = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            // nextInt(bound) is uniform: no modulo bias
            key.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        return new GeneratedKey(key.toString(), (int) Math.floor(length * bitsPerChar));
    }

    private GeneratedKey fromBytes(int bits) {
        byte[] bytes = new byte[bits / 8];
        random.nextBytes(bytes);
        return new GeneratedKey(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes), bits);
    }

    public record GeneratedKey(String key, int entropyBits) {
        @Override
        public String toString() {
            return "GeneratedKey[key=<redacted>, entropyBits=" + entropyBits + "]";
        }
    }
}
