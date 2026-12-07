package com.keyforge.app.web;

import com.keyforge.app.core.AsymmetricAlgorithm;
import com.keyforge.app.core.JwtAlgorithm;
import com.keyforge.app.core.JwtToolbox;
import com.keyforge.app.core.SecretStrengthAnalyzer;
import com.keyforge.app.core.SecretStrengthAnalyzer.SecretEncoding;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

@RestController
@RequestMapping("/api/v1/jwt")
public class JwtController {

    private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {};

    private final JwtToolbox toolbox = new JwtToolbox();
    private final ObjectMapper objectMapper;

    public JwtController(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @PostMapping("/decode")
    public ResponseEntity<DecodeResponse> decode(@Valid @RequestBody DecodeRequest request) {
        var decoded = toolbox.decode(request.token());
        Map<String, Object> header = parseJsonObject(decoded.headerJson(), "header");
        Map<String, Object> payload = parseJsonObject(decoded.payloadJson(), "payload");
        String alg = asString(header.get("alg"));
        String typ = asString(header.get("typ"));
        Long exp = asEpochSeconds(payload.get("exp"));
        Long iat = asEpochSeconds(payload.get("iat"));
        Long nbf = asEpochSeconds(payload.get("nbf"));
        long now = Instant.now().getEpochSecond();
        boolean expired = exp != null && now >= exp;
        boolean notYetValid = nbf != null && now < nbf;
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(new DecodeResponse(
                        header, payload, decoded.signatureB64(), alg, typ, exp, iat, nbf, expired, notYetValid));
    }

    @PostMapping("/verify")
    public ResponseEntity<VerifyResponse> verify(@Valid @RequestBody VerifyRequest request) {
        var decoded = toolbox.decode(request.token());
        Map<String, Object> header = parseJsonObject(decoded.headerJson(), "header");
        String headerAlg = asString(header.get("alg"));
        String requestedAlg = determineRequestedAlgorithm(request.algorithm(), headerAlg);
        boolean algorithmMismatch = headerAlg != null && !headerAlg.equals(requestedAlg);
        boolean valid = verifySignature(request, requestedAlg);
        String message = buildVerifyMessage(valid, requestedAlg, headerAlg, algorithmMismatch);
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(new VerifyResponse(valid, headerAlg, requestedAlg, algorithmMismatch, message));
    }

    @PostMapping("/sign")
    public ResponseEntity<SignResponse> sign(@Valid @RequestBody SignRequest request) {
        String alg = determineSignAlgorithm(request.algorithm());
        var header = buildHeader(alg);
        var payload = buildPayload(request);

        String headerJson = toJson(header);
        String payloadJson = toJson(payload);
        String token = generateToken(request, alg, headerJson, payloadJson);

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(new SignResponse(token, Map.copyOf(header), Map.copyOf(payload)));
    }

    private String determineSignAlgorithm(String algorithm) {
        if (algorithm == null || algorithm.isBlank()) {
            return "HS256";
        }
        return algorithm.trim();
    }

    private String determineRequestedAlgorithm(String requestedAlg, String headerAlg) {
        String algorithm = (requestedAlg == null || requestedAlg.isBlank()) ? headerAlg : requestedAlg.trim();
        if (algorithm == null || algorithm.isBlank()) {
            throw new IllegalArgumentException("Algorithm could not be determined from JWT header or request");
        }
        return algorithm;
    }

    private boolean verifySignature(VerifyRequest request, String algorithm) {
        if (isHmac(algorithm)) {
            return verifyHmacSignature(request, algorithm);
        }
        if (isAsymmetric(algorithm)) {
            return verifyAsymmetricSignature(request, algorithm);
        }
        throw new IllegalArgumentException("Unsupported JWT algorithm: " + algorithm);
    }

    private boolean verifyHmacSignature(VerifyRequest request, String algorithm) {
        if (request.secret() == null || request.secret().isEmpty()) {
            throw new IllegalArgumentException("secret is required for " + algorithm + " verification");
        }
        SecretEncoding encoding = request.secretEncoding() == null ? SecretEncoding.UTF8 : request.secretEncoding();
        byte[] secretBytes = SecretStrengthAnalyzer.decodeSecretBytes(request.secret(), encoding);
        return toolbox.verifyHmac(request.token(), JwtAlgorithm.valueOf(algorithm), secretBytes);
    }

    private boolean verifyAsymmetricSignature(VerifyRequest request, String algorithm) {
        if (request.publicKeyPem() == null || request.publicKeyPem().isBlank()) {
            throw new IllegalArgumentException("publicKeyPem is required for " + algorithm + " verification");
        }
        return toolbox.verifyAsymmetric(request.token(), AsymmetricAlgorithm.valueOf(algorithm), request.publicKeyPem());
    }

    private String buildVerifyMessage(boolean valid, String algorithm, String headerAlg, boolean algorithmMismatch) {
        if (!valid) {
            return "Signature does not match the provided key for " + algorithm + ".";
        }
        if (algorithmMismatch) {
            return "Signature verified with " + algorithm + " (header declares " + headerAlg + ").";
        }
        return "Signature verified with " + algorithm + ".";
    }

    private Map<String, Object> parseJsonObject(String json, String partName) {
        try {
            Map<String, Object> parsed = objectMapper.readValue(json, MAP_TYPE);
            if (parsed == null) {
                throw new IllegalArgumentException("JWT " + partName + " must be a JSON object");
            }
            return parsed;
        } catch (JacksonException ex) {
            throw new IllegalArgumentException("Invalid JSON in JWT " + partName, ex);
        }
    }

    private String toJson(Map<String, Object> value) {
        try {
            return objectMapper.writeValueAsString(value);
        } catch (JacksonException ex) {
            throw new IllegalArgumentException("Failed to serialize JWT JSON", ex);
        }
    }

    private static boolean isHmac(String alg) {
        return "HS256".equals(alg) || "HS384".equals(alg) || "HS512".equals(alg);
    }

    private static boolean isAsymmetric(String alg) {
        return "RS256".equals(alg) || "ES256".equals(alg);
    }

    private Map<String, Object> buildHeader(String alg) {
        var header = new LinkedHashMap<String, Object>();
        header.put("alg", alg);
        header.put("typ", "JWT");
        return header;
    }

    private Map<String, Object> buildPayload(SignRequest request) {
        var payload = new LinkedHashMap<String, Object>();
        if (request.claims() != null) {
            payload.putAll(request.claims());
        }
        addTimestampClaims(payload, request);
        return payload;
    }

    private void addTimestampClaims(Map<String, Object> payload, SignRequest request) {
        long now = Instant.now().getEpochSecond();
        boolean includeIat = request.includeIat() == null || request.includeIat();
        if (includeIat && !payload.containsKey("iat")) {
            payload.put("iat", now);
        }
        if (request.expiresInSeconds() != null) {
            if (request.expiresInSeconds() <= 0) {
                throw new IllegalArgumentException("expiresInSeconds must be greater than 0");
            }
            payload.put("exp", now + request.expiresInSeconds());
        }
    }

    private String generateToken(SignRequest request, String alg, String headerJson, String payloadJson) {
        if (isHmac(alg)) {
            if (request.secret() == null || request.secret().isEmpty()) {
                throw new IllegalArgumentException("secret is required for " + alg + " signing");
            }
            SecretEncoding encoding = request.secretEncoding() == null ? SecretEncoding.UTF8 : request.secretEncoding();
            byte[] secretBytes = SecretStrengthAnalyzer.decodeSecretBytes(request.secret(), encoding);
            return toolbox.signHmac(headerJson, payloadJson, JwtAlgorithm.valueOf(alg), secretBytes);
        }
        if (isAsymmetric(alg)) {
            if (request.privateKeyPem() == null || request.privateKeyPem().isBlank()) {
                throw new IllegalArgumentException("privateKeyPem is required for " + alg + " signing");
            }
            return toolbox.signAsymmetric(
                    headerJson, payloadJson, AsymmetricAlgorithm.valueOf(alg), request.privateKeyPem());
        }
        throw new IllegalArgumentException("Unsupported JWT algorithm: " + alg);
    }

    private static String asString(Object value) {
        return value instanceof String s ? s : null;
    }

    private static Long asEpochSeconds(Object value) {
        return value instanceof Number n ? n.longValue() : null;
    }

    public record DecodeRequest(@NotBlank @Size(max = 16384) String token) {
        @Override
        public String toString() {
            return "DecodeRequest[token=<redacted>]";
        }
    }

    public record DecodeResponse(
            Map<String, Object> header,
            Map<String, Object> payload,
            String signature,
            String alg,
            String typ,
            Long exp,
            Long iat,
            Long nbf,
            boolean expired,
            boolean notYetValid) {
        @Override
        public String toString() {
            return "DecodeResponse[alg=" + alg + ", payload=<redacted>]";
        }
    }

    public record VerifyRequest(
            @NotBlank @Size(max = 16384) String token,
            String algorithm,
            @Size(max = 4096) String secret,
            SecretEncoding secretEncoding,
            @Size(max = 16384) String publicKeyPem) {
        @Override
        public String toString() {
            return "VerifyRequest[token=<redacted>, algorithm=" + algorithm + ", secret=<redacted>]";
        }
    }

    public record VerifyResponse(
            boolean valid,
            String headerAlg,
            String verifiedWith,
            boolean algorithmMismatch,
            String message) {
    }

    public record SignRequest(
            String algorithm,
            Map<String, Object> claims,
            Long expiresInSeconds,
            Boolean includeIat,
            @Size(max = 4096) String secret,
            SecretEncoding secretEncoding,
            @Size(max = 16384) String privateKeyPem) {
        @Override
        public String toString() {
            return "SignRequest[algorithm=" + algorithm + ", secret=<redacted>, claims=<redacted>]";
        }
    }

    public record SignResponse(
            String token,
            Map<String, Object> header,
            Map<String, Object> payload) {
        @Override
        public String toString() {
            return "SignResponse[token=<redacted>, header=" + header + "]";
        }
    }
}
