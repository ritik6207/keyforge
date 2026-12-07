package com.keyforge.adminsetting.security;

import com.keyforge.adminsetting.model.UserAccount;
import com.keyforge.app.config.KeyForgeProperties;
import com.keyforge.app.core.JwtAlgorithm;
import com.keyforge.app.core.JwtToolbox;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import org.springframework.stereotype.Service;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

/** Issues and validates stateless HS256 auth tokens for KeyForge sessions. */
@Service
public class AuthTokenService {

    private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {};

    private final JwtToolbox toolbox = new JwtToolbox();
    private final ObjectMapper objectMapper;
    private final byte[] secretBytes;
    private final long tokenTtlSeconds;

    public AuthTokenService(KeyForgeProperties properties, ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
        this.tokenTtlSeconds = properties.security().tokenTtlSeconds();
        String configured = properties.security().jwtSecret();
        if (configured == null || configured.isBlank()) {
            byte[] random = new byte[32];
            new SecureRandom().nextBytes(random);
            this.secretBytes = random;
        } else {
            this.secretBytes = configured.getBytes(StandardCharsets.UTF_8);
        }
    }

    public String issueToken(UserAccount user) {
        long now = Instant.now().getEpochSecond();
        var header = Map.of("alg", "HS256", "typ", "JWT");
        var payload = new LinkedHashMap<String, Object>();
        payload.put("sub", user.getEmail());
        payload.put("uid", user.getId());
        payload.put("role", user.getRole().name());
        payload.put("iat", now);
        payload.put("exp", now + tokenTtlSeconds);
        try {
            return toolbox.signHmac(
                    objectMapper.writeValueAsString(header),
                    objectMapper.writeValueAsString(payload),
                    JwtAlgorithm.HS256,
                    secretBytes);
        } catch (JacksonException ex) {
            throw new IllegalStateException("Could not serialize auth token", ex);
        }
    }

    public Optional<String> verifyAndExtractEmail(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        try {
            if (!toolbox.verifyHmac(token, JwtAlgorithm.HS256, secretBytes)) {
                return Optional.empty();
            }
            var decoded = toolbox.decode(token);
            Map<String, Object> header = objectMapper.readValue(decoded.headerJson(), MAP_TYPE);
            if (!"HS256".equals(header.get("alg"))) {
                return Optional.empty();
            }
            Map<String, Object> payload = objectMapper.readValue(decoded.payloadJson(), MAP_TYPE);
            Object expObj = payload.get("exp");
            if (!(expObj instanceof Number expNum)) {
                return Optional.empty();
            }
            if (Instant.now().getEpochSecond() >= expNum.longValue()) {
                return Optional.empty();
            }
            Object sub = payload.get("sub");
            return sub instanceof String s && !s.isBlank() ? Optional.of(s) : Optional.empty();
        } catch (RuntimeException ex) {
            return Optional.empty();
        }
    }
}
