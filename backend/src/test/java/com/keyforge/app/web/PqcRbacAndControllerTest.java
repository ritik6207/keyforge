package com.keyforge.app.web;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;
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
class PqcRbacAndControllerTest {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void restrictsPostQuantumCryptoToAdminAndSpecificallyEnabledUsers() throws Exception {
        // 1. Unauthenticated access rejected
        mvc.perform(get("/api/v1/pqc/algorithms"))
                .andExpect(status().isUnauthorized());

        // 2. Register two standard users (pqc-enabled@example.com and pqc-blocked@example.com)
        var enabledUser = registerUser("pqc-enabled@example.com");
        var blockedUser = registerUser("pqc-blocked@example.com");

        // Neither user has PQC access by default
        mvc.perform(get("/api/v1/pqc/algorithms")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enabledUser.token()))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/v1/pqc/keypairs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enabledUser.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"algorithm\":\"ML_KEM_768\"}"))
                .andExpect(status().isForbidden());

        // 3. Admin has PQC access by default
        String adminLoginJson = mvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"admin@keyforge.local\",\"password\":\"Admin@12345\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String adminToken = objectMapper.readTree(adminLoginJson).get("token").asString();

        mvc.perform(get("/api/v1/pqc/algorithms")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.length()").value(9));

        // 4. Admin enables POST_QUANTUM_CRYPTO only for pqc-enabled@example.com
        mvc.perform(put("/api/v1/admin/users/{id}/permissions", enabledUser.id())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "permissions", List.of("SYMMETRIC_KEY", "POST_QUANTUM_CRYPTO")))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessCount").value(2));

        // Enabled user can now generate ML-KEM keys, encapsulate & decapsulate
        String kemPairJson = mvc.perform(post("/api/v1/pqc/keypairs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enabledUser.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"algorithm\":\"ML_KEM_768\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.algorithm").value("ML_KEM_768"))
                .andExpect(jsonPath("$.standard").value("FIPS 203"))
                .andReturn().getResponse().getContentAsString();
        var kemPairNode = objectMapper.readTree(kemPairJson);
        String kemPub = kemPairNode.get("publicKeyPem").asString();
        String kemPriv = kemPairNode.get("privateKeyPem").asString();

        String encJson = mvc.perform(post("/api/v1/pqc/kem/encapsulate")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enabledUser.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "algorithm", "ML_KEM_768",
                                "publicKeyPem", kemPub))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        var encNode = objectMapper.readTree(encJson);

        mvc.perform(post("/api/v1/pqc/kem/decapsulate")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enabledUser.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "algorithm", "ML_KEM_768",
                                "privateKeyPem", kemPriv,
                                "ciphertext", encNode.get("ciphertext").asString()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sharedSecret").value(encNode.get("sharedSecret").asString()));

        // Enabled user can also sign and verify with ML-DSA-65
        String dsaPairJson = mvc.perform(post("/api/v1/pqc/keypairs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enabledUser.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"algorithm\":\"ML_DSA_65\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        var dsaPairNode = objectMapper.readTree(dsaPairJson);

        String signJson = mvc.perform(post("/api/v1/pqc/sign")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enabledUser.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "algorithm", "ML_DSA_65",
                                "privateKeyPem", dsaPairNode.get("privateKeyPem").asString(),
                                "message", "quantum-safe payload"))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String sig = objectMapper.readTree(signJson).get("signature").asString();

        mvc.perform(post("/api/v1/pqc/verify")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enabledUser.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "algorithm", "ML_DSA_65",
                                "publicKeyPem", dsaPairNode.get("publicKeyPem").asString(),
                                "message", "quantum-safe payload",
                                "signature", sig))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));

        // 5. Other user without PQC permission is still forbidden
        mvc.perform(post("/api/v1/pqc/keypairs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + blockedUser.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"algorithm\":\"ML_KEM_768\"}"))
                .andExpect(status().isForbidden());

        // 6. Admin disables POST_QUANTUM_CRYPTO for pqc-enabled@example.com -> immediately revoked
        mvc.perform(put("/api/v1/admin/users/{id}/permissions", enabledUser.id())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "permissions", List.of("SYMMETRIC_KEY")))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessCount").value(1));

        mvc.perform(post("/api/v1/pqc/keypairs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + enabledUser.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"algorithm\":\"ML_KEM_768\"}"))
                .andExpect(status().isForbidden());
    }

    private RegisteredUser registerUser(String email) throws Exception {
        String json = mvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", email,
                                "password", "Password123!"))))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        var node = objectMapper.readTree(json);
        return new RegisteredUser(node.get("user").get("id").asLong(), node.get("token").asString());
    }

    private record RegisteredUser(long id, String token) {
    }
}
