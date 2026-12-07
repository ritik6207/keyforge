package com.keyforge.app.core;

/** HMAC algorithms from RFC 7518 section 3.2: the key must be at least as long as the hash output. */
public enum JwtAlgorithm {
    HS256(256, "HMAC with SHA-256"),
    HS384(384, "HMAC with SHA-384"),
    HS512(512, "HMAC with SHA-512");

    private final int minimumBits;
    private final String description;

    JwtAlgorithm(int minimumBits, String description) {
        this.minimumBits = minimumBits;
        this.description = description;
    }

    public int minimumBits() {
        return minimumBits;
    }

    public String description() {
        return description;
    }
}
