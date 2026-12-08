package com.keyforge.app.core;

import com.keyforge.app.core.PqcAlgorithm.Family;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.KEM;
import javax.crypto.SecretKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Framework-free NIST Post-Quantum Cryptography engine supporting ML-KEM (FIPS 203),
 * ML-DSA (FIPS 204), and SLH-DSA (FIPS 205). Never stores or logs private keys or shared secrets.
 */
public final class PqcToolbox {

    private static final Provider BC_PROVIDER = new BouncyCastleProvider();
    private static final Base64.Encoder B64_URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64_URL_DECODER = Base64.getUrlDecoder();

    private final SecureRandom random = new SecureRandom();

    public static Provider provider() {
        return BC_PROVIDER;
    }

    public GeneratedPqcKeyPair generateKeyPair(PqcAlgorithm algorithm) {
        if (algorithm == null) {
            throw new IllegalArgumentException("algorithm must not be null");
        }
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm.jcaName(), BC_PROVIDER);
            generator.initialize(resolveParameterSpec(algorithm), random);
            KeyPair pair = generator.generateKeyPair();
            byte[] privateDer = pair.getPrivate().getEncoded();
            byte[] publicDer = pair.getPublic().getEncoded();
            String privatePem = AsymmetricKeyFactory.toPem("PRIVATE KEY", privateDer);
            String publicPem = AsymmetricKeyFactory.toPem("PUBLIC KEY", publicDer);
            String fingerprint = sha256Base64Url(publicDer);
            return new GeneratedPqcKeyPair(
                    algorithm,
                    algorithm.jcaName(),
                    algorithm.family(),
                    algorithm.standard(),
                    algorithm.nistLevel(),
                    privatePem,
                    publicPem,
                    publicDer.length,
                    privateDer.length,
                    fingerprint);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to generate PQC key pair for " + algorithm.jcaName(), ex);
        }
    }

    public KemEncapsulationResult encapsulate(PqcAlgorithm algorithm, String publicKeyPem) {
        requireFamily(algorithm, Family.KEM, "encapsulation");
        if (publicKeyPem == null || publicKeyPem.isBlank()) {
            throw new IllegalArgumentException("publicKeyPem must not be blank");
        }
        try {
            PublicKey publicKey = parsePublicKey(publicKeyPem, algorithm);
            KEM kem = KEM.getInstance("ML-KEM", BC_PROVIDER);
            KEM.Encapsulator encapsulator = kem.newEncapsulator(publicKey, null, random);
            KEM.Encapsulated encapsulated = encapsulator.encapsulate();
            byte[] secretBytes = encapsulated.key().getEncoded();
            byte[] ciphertextBytes = encapsulated.encapsulation();
            return new KemEncapsulationResult(
                    algorithm,
                    B64_URL_ENCODER.encodeToString(secretBytes),
                    B64_URL_ENCODER.encodeToString(ciphertextBytes),
                    secretBytes.length,
                    ciphertextBytes.length);
        } catch (GeneralSecurityException ex) {
            throw new IllegalArgumentException("Could not encapsulate with provided " + algorithm.jcaName() + " public key", ex);
        }
    }

    public KemDecapsulationResult decapsulate(
            PqcAlgorithm algorithm, String privateKeyPem, String ciphertextBase64Url) {
        requireFamily(algorithm, Family.KEM, "decapsulation");
        if (privateKeyPem == null || privateKeyPem.isBlank()) {
            throw new IllegalArgumentException("privateKeyPem must not be blank");
        }
        if (ciphertextBase64Url == null || ciphertextBase64Url.isBlank()) {
            throw new IllegalArgumentException("ciphertext must not be blank");
        }
        byte[] ciphertext = decodeBase64Url(ciphertextBase64Url, "ciphertext");
        try {
            PrivateKey privateKey = parsePrivateKey(privateKeyPem, algorithm);
            KEM kem = KEM.getInstance("ML-KEM", BC_PROVIDER);
            KEM.Decapsulator decapsulator = kem.newDecapsulator(privateKey);
            SecretKey secretKey = decapsulator.decapsulate(ciphertext);
            byte[] secretBytes = secretKey.getEncoded();
            return new KemDecapsulationResult(
                    algorithm,
                    B64_URL_ENCODER.encodeToString(secretBytes),
                    secretBytes.length);
        } catch (GeneralSecurityException ex) {
            throw new IllegalArgumentException(
                    "Could not decapsulate ciphertext with provided " + algorithm.jcaName() + " private key", ex);
        }
    }

    public PqcSignatureResult signMessage(PqcAlgorithm algorithm, String privateKeyPem, String message) {
        requireFamily(algorithm, Family.SIGNATURE, "signing");
        if (privateKeyPem == null || privateKeyPem.isBlank()) {
            throw new IllegalArgumentException("privateKeyPem must not be blank");
        }
        if (message == null || message.isEmpty()) {
            throw new IllegalArgumentException("message must not be empty");
        }
        try {
            PrivateKey privateKey = parsePrivateKey(privateKeyPem, algorithm);
            Signature signer = Signature.getInstance(algorithm.jcaName(), BC_PROVIDER);
            signer.initSign(privateKey, random);
            signer.update(message.getBytes(StandardCharsets.UTF_8));
            byte[] signatureBytes = signer.sign();
            return new PqcSignatureResult(
                    algorithm,
                    B64_URL_ENCODER.encodeToString(signatureBytes),
                    signatureBytes.length);
        } catch (GeneralSecurityException ex) {
            throw new IllegalArgumentException("Could not sign message with provided " + algorithm.jcaName() + " private key", ex);
        }
    }

    public boolean verifyMessage(
            PqcAlgorithm algorithm, String publicKeyPem, String message, String signatureBase64Url) {
        requireFamily(algorithm, Family.SIGNATURE, "verification");
        if (publicKeyPem == null || publicKeyPem.isBlank()) {
            throw new IllegalArgumentException("publicKeyPem must not be blank");
        }
        if (message == null || message.isEmpty()) {
            throw new IllegalArgumentException("message must not be empty");
        }
        if (signatureBase64Url == null || signatureBase64Url.isBlank()) {
            throw new IllegalArgumentException("signature must not be blank");
        }
        byte[] sigBytes;
        try {
            sigBytes = decodeBase64Url(signatureBase64Url, "signature");
        } catch (IllegalArgumentException ex) {
            return false;
        }
        try {
            PublicKey publicKey = parsePublicKey(publicKeyPem, algorithm);
            Signature verifier = Signature.getInstance(algorithm.jcaName(), BC_PROVIDER);
            verifier.initVerify(publicKey);
            verifier.update(message.getBytes(StandardCharsets.UTF_8));
            return verifier.verify(sigBytes);
        } catch (GeneralSecurityException ex) {
            throw new IllegalArgumentException("Could not verify with provided " + algorithm.jcaName() + " public key", ex);
        }
    }

    private static java.security.spec.AlgorithmParameterSpec resolveParameterSpec(PqcAlgorithm algorithm) {
        return switch (algorithm) {
            case ML_KEM_512 -> org.bouncycastle.jcajce.spec.MLKEMParameterSpec.ml_kem_512;
            case ML_KEM_768 -> org.bouncycastle.jcajce.spec.MLKEMParameterSpec.ml_kem_768;
            case ML_KEM_1024 -> org.bouncycastle.jcajce.spec.MLKEMParameterSpec.ml_kem_1024;
            case ML_DSA_44 -> org.bouncycastle.jcajce.spec.MLDSAParameterSpec.ml_dsa_44;
            case ML_DSA_65 -> org.bouncycastle.jcajce.spec.MLDSAParameterSpec.ml_dsa_65;
            case ML_DSA_87 -> org.bouncycastle.jcajce.spec.MLDSAParameterSpec.ml_dsa_87;
            case SLH_DSA_SHA2_128F -> org.bouncycastle.jcajce.spec.SLHDSAParameterSpec.slh_dsa_sha2_128f;
            case SLH_DSA_SHA2_192F -> org.bouncycastle.jcajce.spec.SLHDSAParameterSpec.slh_dsa_sha2_192f;
            case SLH_DSA_SHA2_256F -> org.bouncycastle.jcajce.spec.SLHDSAParameterSpec.slh_dsa_sha2_256f;
        };
    }

    private static void requireFamily(PqcAlgorithm algorithm, Family expected, String operation) {
        if (algorithm == null) {
            throw new IllegalArgumentException("algorithm must not be null");
        }
        if (algorithm.family() != expected) {
            throw new IllegalArgumentException(
                    algorithm.jcaName() + " does not support " + operation + " (requires " + expected + " algorithm)");
        }
    }

    private static PublicKey parsePublicKey(String pem, PqcAlgorithm algorithm) throws GeneralSecurityException {
        byte[] der = JwtToolbox.decodePem(pem, "PUBLIC KEY");
        return KeyFactory.getInstance(algorithm.jcaName(), BC_PROVIDER).generatePublic(new X509EncodedKeySpec(der));
    }

    private static PrivateKey parsePrivateKey(String pem, PqcAlgorithm algorithm) throws GeneralSecurityException {
        byte[] der = JwtToolbox.decodePem(pem, "PRIVATE KEY");
        return KeyFactory.getInstance(algorithm.jcaName(), BC_PROVIDER).generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    private static byte[] decodeBase64Url(String input, String fieldName) {
        try {
            return B64_URL_DECODER.decode(input.trim());
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Invalid Base64URL in " + fieldName, ex);
        }
    }

    private static String sha256Base64Url(byte[] input) throws GeneralSecurityException {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(input);
        return B64_URL_ENCODER.encodeToString(digest);
    }

    public record GeneratedPqcKeyPair(
            PqcAlgorithm algorithm,
            String label,
            Family family,
            String standard,
            int nistLevel,
            String privateKeyPem,
            String publicKeyPem,
            int publicKeyBytes,
            int privateKeyBytes,
            String fingerprint) {

        @Override
        public String toString() {
            return "GeneratedPqcKeyPair[algorithm=" + algorithm
                    + ", standard=" + standard
                    + ", nistLevel=" + nistLevel
                    + ", privateKeyPem=<redacted>"
                    + ", fingerprint=" + fingerprint + "]";
        }
    }

    public record KemEncapsulationResult(
            PqcAlgorithm algorithm,
            String sharedSecret,
            String ciphertext,
            int sharedSecretBytes,
            int ciphertextBytes) {

        @Override
        public String toString() {
            return "KemEncapsulationResult[algorithm=" + algorithm
                    + ", sharedSecret=<redacted>"
                    + ", ciphertextBytes=" + ciphertextBytes + "]";
        }
    }

    public record KemDecapsulationResult(
            PqcAlgorithm algorithm,
            String sharedSecret,
            int sharedSecretBytes) {

        @Override
        public String toString() {
            return "KemDecapsulationResult[algorithm=" + algorithm
                    + ", sharedSecret=<redacted>"
                    + ", sharedSecretBytes=" + sharedSecretBytes + "]";
        }
    }

    public record PqcSignatureResult(
            PqcAlgorithm algorithm,
            String signature,
            int signatureBytes) {

        @Override
        public String toString() {
            return "PqcSignatureResult[algorithm=" + algorithm
                    + ", signatureBytes=" + signatureBytes + "]";
        }
    }
}
