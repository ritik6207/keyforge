package com.keyforge.app.core;

/** NIST-standardized post-quantum cryptographic algorithms supported via BouncyCastle. */
public enum PqcAlgorithm {
    ML_KEM_512(
            Family.KEM,
            "ML-KEM-512",
            "FIPS 203",
            1,
            "Module-Lattice Key Encapsulation (128-bit quantum security level)."),
    ML_KEM_768(
            Family.KEM,
            "ML-KEM-768",
            "FIPS 203",
            3,
            "Module-Lattice Key Encapsulation (192-bit quantum security level, recommended)."),
    ML_KEM_1024(
            Family.KEM,
            "ML-KEM-1024",
            "FIPS 203",
            5,
            "Module-Lattice Key Encapsulation (256-bit quantum security level)."),
    ML_DSA_44(
            Family.SIGNATURE,
            "ML-DSA-44",
            "FIPS 204",
            2,
            "Module-Lattice Digital Signature (NIST security level 2)."),
    ML_DSA_65(
            Family.SIGNATURE,
            "ML-DSA-65",
            "FIPS 204",
            3,
            "Module-Lattice Digital Signature (NIST security level 3, recommended)."),
    ML_DSA_87(
            Family.SIGNATURE,
            "ML-DSA-87",
            "FIPS 204",
            5,
            "Module-Lattice Digital Signature (NIST security level 5)."),
    SLH_DSA_SHA2_128F(
            Family.SIGNATURE,
            "SLH-DSA-SHA2-128F",
            "FIPS 205",
            1,
            "Stateless Hash-Based Signature using SHA-2 (level 1, fast variant)."),
    SLH_DSA_SHA2_192F(
            Family.SIGNATURE,
            "SLH-DSA-SHA2-192F",
            "FIPS 205",
            3,
            "Stateless Hash-Based Signature using SHA-2 (level 3, fast variant)."),
    SLH_DSA_SHA2_256F(
            Family.SIGNATURE,
            "SLH-DSA-SHA2-256F",
            "FIPS 205",
            5,
            "Stateless Hash-Based Signature using SHA-2 (level 5, fast variant).");

    public enum Family {
        KEM,
        SIGNATURE
    }

    private final Family family;
    private final String jcaName;
    private final String standard;
    private final int nistLevel;
    private final String description;

    PqcAlgorithm(Family family, String jcaName, String standard, int nistLevel, String description) {
        this.family = family;
        this.jcaName = jcaName;
        this.standard = standard;
        this.nistLevel = nistLevel;
        this.description = description;
    }

    public Family family() {
        return family;
    }

    public String jcaName() {
        return jcaName;
    }

    public String standard() {
        return standard;
    }

    public int nistLevel() {
        return nistLevel;
    }

    public String description() {
        return description;
    }

    public boolean isKem() {
        return family == Family.KEM;
    }

    public boolean isSignature() {
        return family == Family.SIGNATURE;
    }
}
