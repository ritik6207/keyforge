package com.keyforge.app.web;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class JwtControllerTest {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private ObjectMapper objectMapper;

    private String adminToken;

    @BeforeEach
    void authenticate() throws Exception {
        String json = mvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"admin@keyforge.local\",\"password\":\"Admin@12345\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        adminToken = objectMapper.readTree(json).get("token").asString();
    }

    @Test
    void signsDecodesAndVerifiesHmacToken() throws Exception {
        String secret = "super-long-random-testing-secret-key-at-least-32-bytes";
        String signBody = """
                {
                  "algorithm": "HS256",
                  "claims": {"sub": "user-123", "role": "editor"},
                  "expiresInSeconds": 3600,
                  "includeIat": true,
                  "secret": "%s",
                  "secretEncoding": "UTF8"
                }
                """.formatted(secret);

        String signResponse = mvc.perform(post("/api/v1/jwt/sign")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(signBody))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.header.alg").value("HS256"))
                .andExpect(jsonPath("$.payload.sub").value("user-123"))
                .andExpect(jsonPath("$.payload.exp").isNumber())
                .andReturn().getResponse().getContentAsString();

        String token = objectMapper.readTree(signResponse).get("token").asString();

        mvc.perform(post("/api/v1/jwt/decode")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("token", token))))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.alg").value("HS256"))
                .andExpect(jsonPath("$.payload.role").value("editor"))
                .andExpect(jsonPath("$.expired").value(false));

        mvc.perform(post("/api/v1/jwt/verify")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "token", token,
                                "algorithm", "HS256",
                                "secret", secret,
                                "secretEncoding", "UTF8"))))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.algorithmMismatch").value(false));

        mvc.perform(post("/api/v1/jwt/verify")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "token", token,
                                "algorithm", "HS256",
                                "secret", "wrong-secret",
                                "secretEncoding", "UTF8"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(false));
    }

    @Test
    void signsAndVerifiesEs256TokenWithGeneratedKeyPair() throws Exception {
        String keyPairJson = mvc.perform(post("/api/v1/keypairs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"algorithm\":\"ES256\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        var keyPairNode = objectMapper.readTree(keyPairJson);
        String privateKeyPem = keyPairNode.get("privateKeyPem").asString();
        String publicKeyPem = keyPairNode.get("publicKeyPem").asString();

        String signJson = mvc.perform(post("/api/v1/jwt/sign")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "algorithm", "ES256",
                                "claims", Map.of("sub", "ec-client"),
                                "expiresInSeconds", 900,
                                "privateKeyPem", privateKeyPem))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.header.alg").value("ES256"))
                .andReturn().getResponse().getContentAsString();

        String token = objectMapper.readTree(signJson).get("token").asString();

        mvc.perform(post("/api/v1/jwt/verify")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "token", token,
                                "algorithm", "ES256",
                                "publicKeyPem", publicKeyPem))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));
    }

    @Test
    void returnsProblemDetailOnMalformedJwt() throws Exception {
        mvc.perform(post("/api/v1/jwt/decode")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"not-a-jwt\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").isNotEmpty());
    }
}
