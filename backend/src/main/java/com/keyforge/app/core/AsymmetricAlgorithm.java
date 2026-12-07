package com.keyforge.app.core;

/** Asymmetric JWT signing algorithms supported for key pair generation, signing and verification. */
public enum AsymmetricAlgorithm {
    RS256("RSA", "SHA256withRSA", 2048, "RSASSA-PKCS1-v1_5 using SHA-256"),
    ES256("EC", "SHA256withECDSA", 256, "ECDSA using P-256 and SHA-256");

    private final String keyAlgorithm;
    private final String signatureAlgorithm;
    private final int defaultBits;
    private final String description;

    AsymmetricAlgorithm(String keyAlgorithm, String signatureAlgorithm, int defaultBits, String description) {
        this.keyAlgorithm = keyAlgorithm;
        this.signatureAlgorithm = signatureAlgorithm;
        this.defaultBits = defaultBits;
        this.description = description;
    }

    public String keyAlgorithm() {
        return keyAlgorithm;
    }

    public String signatureAlgorithm() {
        return signatureAlgorithm;
    }

    public int defaultBits() {
        return defaultBits;
    }

    public String description() {
        return description;
    }
}
