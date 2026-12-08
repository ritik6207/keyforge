package com.keyforge.adminsetting.model;

import java.util.EnumSet;
import java.util.Set;

/** Granular feature permissions assignable by an administrator to individual users. */
public enum FeaturePermission {
    SYMMETRIC_KEY(
            "Symmetric key generator",
            "Generate single HMAC secret keys (HS256, HS384, HS512).",
            true),
    BATCH_KEY_GENERATION(
            "Multi-environment batch keys",
            "Generate multiple keys at once (dev, staging, production).",
            false),
    ASYMMETRIC_KEYPAIR(
            "Asymmetric key pairs",
            "Generate RS256 and ES256 public/private PEM key pairs.",
            false),
    JWT_DECODER_VERIFIER(
            "JWT decoder & verifier",
            "Decode JWT header/payload/expiry and verify signatures.",
            false),
    TEST_TOKEN_BUILDER(
            "Test token builder",
            "Enter claims and expiry to sign test JWTs.",
            false),
    STRENGTH_CHECKER(
            "Secret strength checker",
            "Analyze existing secrets for bit length and predictability.",
            false),
    POST_QUANTUM_CRYPTO(
            "Post-quantum cryptography",
            "Admin-controlled access to NIST PQC (ML-KEM, ML-DSA, SLH-DSA) keys, KEM, and signatures.",
            false);

    private final String label;
    private final String description;
    private final boolean defaultForUser;

    FeaturePermission(String label, String description, boolean defaultForUser) {
        this.label = label;
        this.description = description;
        this.defaultForUser = defaultForUser;
    }

    public String label() {
        return label;
    }

    public String description() {
        return description;
    }

    public boolean defaultForUser() {
        return defaultForUser;
    }

    public static Set<FeaturePermission> defaultUserPermissions() {
        var defaults = EnumSet.noneOf(FeaturePermission.class);
        for (FeaturePermission permission : values()) {
            if (permission.defaultForUser) {
                defaults.add(permission);
            }
        }
        return defaults;
    }
}
