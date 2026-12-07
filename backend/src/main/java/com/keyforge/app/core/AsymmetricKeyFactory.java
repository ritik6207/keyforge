package com.keyforge.app.core;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Framework-free RS256 and ES256 key pair generator. Generated private keys are never stored or logged. */
public final class AsymmetricKeyFactory {

    private static final List<Integer> ALLOWED_RSA_BITS = List.of(2048, 3072, 4096);
    private final SecureRandom random = new SecureRandom();

    public GeneratedKeyPair generate(AsymmetricAlgorithm algorithm, Integer requestedBits) {
        int bits = resolveBits(algorithm, requestedBits);
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm.keyAlgorithm());
            if (algorithm == AsymmetricAlgorithm.RS256) {
                generator.initialize(bits, random);
            } else {
                generator.initialize(new ECGenParameterSpec("secp256r1"), random);
            }
            KeyPair pair = generator.generateKeyPair();
            byte[] privateDer = pair.getPrivate().getEncoded();
            byte[] publicDer = pair.getPublic().getEncoded();
            String privatePem = toPem("PRIVATE KEY", privateDer);
            String publicPem = toPem("PUBLIC KEY", publicDer);
            String fingerprint = sha256Base64Url(publicDer);
            Map<String, Object> publicJwk = buildPublicJwk(algorithm, pair, fingerprint);
            return new GeneratedKeyPair(algorithm, bits, privatePem, publicPem, fingerprint, publicJwk);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to generate " + algorithm + " key pair", ex);
        }
    }

    private int resolveBits(AsymmetricAlgorithm algorithm, Integer requestedBits) {
        if (algorithm == AsymmetricAlgorithm.ES256) {
            if (requestedBits != null && requestedBits != 256) {
                throw new IllegalArgumentException("ES256 uses P-256 (256 bits) only");
            }
            return 256;
        }
        int bits = requestedBits == null ? algorithm.defaultBits() : requestedBits;
        if (!ALLOWED_RSA_BITS.contains(bits)) {
            throw new IllegalArgumentException("RS256 key size must be 2048, 3072 or 4096 bits");
        }
        return bits;
    }

    private Map<String, Object> buildPublicJwk(
            AsymmetricAlgorithm algorithm, KeyPair pair, String kid) {
        var encoder = Base64.getUrlEncoder().withoutPadding();
        var jwk = new LinkedHashMap<String, Object>();
        if (algorithm == AsymmetricAlgorithm.RS256 && pair.getPublic() instanceof RSAPublicKey rsa) {
            jwk.put("kty", "RSA");
            jwk.put("use", "sig");
            jwk.put("alg", "RS256");
            jwk.put("kid", kid);
            jwk.put("n", encoder.encodeToString(toUnsignedBytes(rsa.getModulus())));
            jwk.put("e", encoder.encodeToString(toUnsignedBytes(rsa.getPublicExponent())));
        } else if (pair.getPublic() instanceof ECPublicKey ec) {
            jwk.put("kty", "EC");
            jwk.put("crv", "P-256");
            jwk.put("use", "sig");
            jwk.put("alg", "ES256");
            jwk.put("kid", kid);
            jwk.put("x", encoder.encodeToString(toFixedUnsignedBytes(ec.getW().getAffineX(), 32)));
            jwk.put("y", encoder.encodeToString(toFixedUnsignedBytes(ec.getW().getAffineY(), 32)));
        }
        return Map.copyOf(jwk);
    }

    static String toPem(String type, byte[] derBytes) {
        String b64 = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(derBytes);
        return "-----BEGIN " + type + "-----\n" + b64 + "\n-----END " + type + "-----";
    }

    private static String sha256Base64Url(byte[] input) throws GeneralSecurityException {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(input);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }

    private static byte[] toUnsignedBytes(BigInteger value) {
        byte[] raw = value.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            byte[] trimmed = new byte[raw.length - 1];
            System.arraycopy(raw, 1, trimmed, 0, trimmed.length);
            return trimmed;
        }
        return raw;
    }

    private static byte[] toFixedUnsignedBytes(BigInteger value, int length) {
        byte[] unsigned = toUnsignedBytes(value);
        if (unsigned.length == length) {
            return unsigned;
        }
        byte[] fixed = new byte[length];
        int copyLen = Math.min(unsigned.length, length);
        System.arraycopy(unsigned, unsigned.length - copyLen, fixed, length - copyLen, copyLen);
        return fixed;
    }

    public record GeneratedKeyPair(
            AsymmetricAlgorithm algorithm,
            int bits,
            String privateKeyPem,
            String publicKeyPem,
            String fingerprint,
            Map<String, Object> publicJwk) {

        @Override
        public String toString() {
            return "GeneratedKeyPair[algorithm=" + algorithm
                    + ", bits=" + bits
                    + ", privateKeyPem=<redacted>"
                    + ", fingerprint=" + fingerprint + "]";
        }
    }
}
