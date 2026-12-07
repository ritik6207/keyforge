package com.keyforge.app.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Framework-free JWS/JWT decoding, signing and signature verification. Never logs or stores secrets or tokens. */
public final class JwtToolbox {

    private static final Base64.Encoder B64_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64_DECODER = Base64.getUrlDecoder();

    public DecodedJwt decode(String token) {
        if (token == null || token.isBlank()) {
            throw new IllegalArgumentException("JWT token must not be blank");
        }
        String trimmed = token.trim();
        String[] parts = trimmed.split("\\.", -1);
        if (parts.length != 3) {
            throw new IllegalArgumentException("JWT must have 3 dot-separated parts (header.payload.signature)");
        }
        if (parts[0].isEmpty() || parts[1].isEmpty()) {
            throw new IllegalArgumentException("JWT header and payload must not be empty");
        }
        String headerJson = decodeUtf8Base64Url(parts[0], "header");
        String payloadJson = decodeUtf8Base64Url(parts[1], "payload");
        String signingInput = parts[0] + "." + parts[1];
        return new DecodedJwt(headerJson, payloadJson, parts[2], signingInput);
    }

    public boolean verifyHmac(String token, JwtAlgorithm algorithm, byte[] secretBytes) {
        if (secretBytes == null || secretBytes.length == 0) {
            throw new IllegalArgumentException("Secret must not be empty");
        }
        DecodedJwt decoded = decode(token);
        if (decoded.signatureB64().isEmpty()) {
            return false;
        }
        byte[] actualSig;
        try {
            actualSig = B64_DECODER.decode(decoded.signatureB64());
        } catch (IllegalArgumentException ex) {
            return false;
        }
        byte[] expectedSig = hmac(algorithm, decoded.signingInput().getBytes(StandardCharsets.UTF_8), secretBytes);
        return MessageDigest.isEqual(expectedSig, actualSig);
    }

    public boolean verifyAsymmetric(String token, AsymmetricAlgorithm algorithm, String publicKeyPem) {
        if (publicKeyPem == null || publicKeyPem.isBlank()) {
            throw new IllegalArgumentException("Public key PEM must not be blank");
        }
        DecodedJwt decoded = decode(token);
        if (decoded.signatureB64().isEmpty()) {
            return false;
        }
        byte[] signatureBytes;
        try {
            signatureBytes = B64_DECODER.decode(decoded.signatureB64());
        } catch (IllegalArgumentException ex) {
            return false;
        }
        try {
            PublicKey publicKey = parsePublicKey(publicKeyPem, algorithm);
            Signature verifier = Signature.getInstance(algorithm.signatureAlgorithm());
            verifier.initVerify(publicKey);
            verifier.update(decoded.signingInput().getBytes(StandardCharsets.UTF_8));
            byte[] sigToVerify = algorithm == AsymmetricAlgorithm.ES256
                    ? p1363ToDer(signatureBytes, 32)
                    : signatureBytes;
            return verifier.verify(sigToVerify);
        } catch (IllegalArgumentException ex) {
            return false;
        } catch (GeneralSecurityException ex) {
            throw new IllegalArgumentException("Could not verify with provided public key", ex);
        }
    }

    public String signHmac(String headerJson, String payloadJson, JwtAlgorithm algorithm, byte[] secretBytes) {
        if (secretBytes == null || secretBytes.length == 0) {
            throw new IllegalArgumentException("Secret must not be empty");
        }
        String signingInput = encodePart(headerJson) + "." + encodePart(payloadJson);
        byte[] sig = hmac(algorithm, signingInput.getBytes(StandardCharsets.UTF_8), secretBytes);
        return signingInput + "." + B64_ENCODER.encodeToString(sig);
    }

    public String signAsymmetric(
            String headerJson, String payloadJson, AsymmetricAlgorithm algorithm, String privateKeyPem) {
        if (privateKeyPem == null || privateKeyPem.isBlank()) {
            throw new IllegalArgumentException("Private key PEM must not be blank");
        }
        String signingInput = encodePart(headerJson) + "." + encodePart(payloadJson);
        try {
            PrivateKey privateKey = parsePrivateKey(privateKeyPem, algorithm);
            Signature signer = Signature.getInstance(algorithm.signatureAlgorithm());
            signer.initSign(privateKey);
            signer.update(signingInput.getBytes(StandardCharsets.UTF_8));
            byte[] sig = signer.sign();
            byte[] jwsSig = algorithm == AsymmetricAlgorithm.ES256 ? derToP1363(sig, 32) : sig;
            return signingInput + "." + B64_ENCODER.encodeToString(jwsSig);
        } catch (GeneralSecurityException ex) {
            throw new IllegalArgumentException("Could not sign with provided private key", ex);
        }
    }

    private static String encodePart(String json) {
        return B64_ENCODER.encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static String decodeUtf8Base64Url(String part, String label) {
        try {
            byte[] decoded = B64_DECODER.decode(part);
            return new String(decoded, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Invalid Base64URL in JWT " + label, ex);
        }
    }

    private static byte[] hmac(JwtAlgorithm algorithm, byte[] data, byte[] secret) {
        String macAlg = switch (algorithm) {
            case HS256 -> "HmacSHA256";
            case HS384 -> "HmacSHA384";
            case HS512 -> "HmacSHA512";
        };
        try {
            Mac mac = Mac.getInstance(macAlg);
            mac.init(new SecretKeySpec(secret, macAlg));
            return mac.doFinal(data);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC calculation failed", ex);
        }
    }

    private static PublicKey parsePublicKey(String pem, AsymmetricAlgorithm algorithm) throws GeneralSecurityException {
        byte[] der = decodePem(pem, "PUBLIC KEY");
        return KeyFactory.getInstance(algorithm.keyAlgorithm()).generatePublic(new X509EncodedKeySpec(der));
    }

    private static PrivateKey parsePrivateKey(String pem, AsymmetricAlgorithm algorithm) throws GeneralSecurityException {
        byte[] der = decodePem(pem, "PRIVATE KEY");
        return KeyFactory.getInstance(algorithm.keyAlgorithm()).generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    private static byte[] decodePem(String pem, String expectedHeader) {
        String normalized = pem.replace("\r\n", "\n").trim();
        String begin = "-----BEGIN " + expectedHeader + "-----";
        String end = "-----END " + expectedHeader + "-----";
        if (!normalized.contains(begin) || !normalized.contains(end)) {
            throw new IllegalArgumentException("Expected PEM block: " + begin);
        }
        String body = normalized
                .replace(begin, "")
                .replace(end, "")
                .replaceAll("\\s+", "");
        try {
            return Base64.getDecoder().decode(body);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Invalid Base64 in PEM block", ex);
        }
    }

    /** Convert ASN.1 DER ECDSA signature to fixed-width IEEE P1363 (R || S) per RFC 7515. */
    static byte[] derToP1363(byte[] der, int coordLength) {
        if (der.length < 8 || der[0] != 0x30) {
            throw new IllegalArgumentException("Invalid DER ECDSA signature");
        }
        int offset = der[1] == (byte) 0x81 ? 3 : 2;
        if (offset >= der.length || der[offset] != 0x02) {
            throw new IllegalArgumentException("Invalid DER ECDSA signature");
        }
        int rLen = der[offset + 1] & 0xFF;
        int rStart = offset + 2;
        int sTag = rStart + rLen;
        if (sTag + 1 >= der.length || der[sTag] != 0x02) {
            throw new IllegalArgumentException("Invalid DER ECDSA signature");
        }
        int sLen = der[sTag + 1] & 0xFF;
        int sStart = sTag + 2;
        if (sStart + sLen > der.length) {
            throw new IllegalArgumentException("Invalid DER ECDSA signature");
        }
        byte[] out = new byte[coordLength * 2];
        copyIntegerToFixed(der, rStart, rLen, out, 0, coordLength);
        copyIntegerToFixed(der, sStart, sLen, out, coordLength, coordLength);
        return out;
    }

    /** Convert fixed-width IEEE P1363 (R || S) JWS signature to ASN.1 DER for Java Signature verification. */
    static byte[] p1363ToDer(byte[] p1363, int coordLength) {
        if (p1363.length != coordLength * 2) {
            throw new IllegalArgumentException("Invalid ES256 signature length");
        }
        byte[] r = toDerIntegerBytes(p1363, 0, coordLength);
        byte[] s = toDerIntegerBytes(p1363, coordLength, coordLength);
        int seqLen = 2 + r.length + 2 + s.length;
        byte[] der = new byte[(seqLen > 127 ? 3 : 2) + seqLen];
        int i = 0;
        der[i++] = 0x30;
        if (seqLen > 127) {
            der[i++] = (byte) 0x81;
        }
        der[i++] = (byte) seqLen;
        der[i++] = 0x02;
        der[i++] = (byte) r.length;
        System.arraycopy(r, 0, der, i, r.length);
        i += r.length;
        der[i++] = 0x02;
        der[i++] = (byte) s.length;
        System.arraycopy(s, 0, der, i, s.length);
        return der;
    }

    private static void copyIntegerToFixed(
            byte[] src, int srcPos, int srcLen, byte[] dst, int dstPos, int targetLen) {
        int start = srcPos;
        int len = srcLen;
        while (len > 0 && src[start] == 0) {
            start++;
            len--;
        }
        if (len > targetLen) {
            throw new IllegalArgumentException("ECDSA coordinate exceeds expected size");
        }
        System.arraycopy(src, start, dst, dstPos + (targetLen - len), len);
    }

    private static byte[] toDerIntegerBytes(byte[] src, int offset, int length) {
        int start = offset;
        int end = offset + length;
        while (start < end - 1 && src[start] == 0) {
            start++;
        }
        int trimmedLen = end - start;
        boolean needsSignPad = (src[start] & 0x80) != 0;
        byte[] out = new byte[trimmedLen + (needsSignPad ? 1 : 0)];
        System.arraycopy(src, start, out, needsSignPad ? 1 : 0, trimmedLen);
        return Arrays.copyOf(out, out.length);
    }

    public record DecodedJwt(String headerJson, String payloadJson, String signatureB64, String signingInput) {
        @Override
        public String toString() {
            return "DecodedJwt[header=<redacted>, payload=<redacted>]";
        }
    }
}
