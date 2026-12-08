package com.keyforge.adminsetting;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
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
class RbacAndAdminPanelTest {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void rejectsUnauthenticatedAccessAndGrantsDefaultUserOnlySymmetricSingleKey() throws Exception {
        mvc.perform(post("/api/v1/keys")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"bits\":256,\"type\":\"ALPHANUMERIC\"}"))
                .andExpect(status().isUnauthorized());

        String registerJson = mvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"alice@example.com\",\"password\":\"Password123!\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.user.role").value("USER"))
                .andExpect(jsonPath("$.user.permissions.length()").value(1))
                .andExpect(jsonPath("$.user.permissions[0]").value("SYMMETRIC_KEY"))
                .andReturn().getResponse().getContentAsString();

        String aliceToken = objectMapper.readTree(registerJson).get("token").asString();
        Long aliceId = objectMapper.readTree(registerJson).get("user").get("id").asLong();

        // Allowed by default for USER
        mvc.perform(post("/api/v1/keys")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"bits\":256,\"type\":\"ALPHANUMERIC\"}"))
                .andExpect(status().isOk());

        // Blocked by default for USER
        mvc.perform(post("/api/v1/keys/batch")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"bits\":256,\"type\":\"ALPHANUMERIC\",\"labels\":[\"dev\",\"prod\"]}"))
                .andExpect(status().isForbidden());

        mvc.perform(post("/api/v1/keypairs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"algorithm\":\"ES256\"}"))
                .andExpect(status().isForbidden());

        mvc.perform(post("/api/v1/jwt/sign")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"algorithm\":\"HS256\",\"claims\":{\"sub\":\"a\"},\"secret\":\"secret-at-least-32-bytes-long-testing\"}"))
                .andExpect(status().isForbidden());

        mvc.perform(get("/api/v1/admin/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + aliceToken))
                .andExpect(status().isForbidden());

        // Admin logs in, searches by email, sees 1/7 feature access, ticks checkboxes & saves
        String adminLoginJson = mvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"admin@keyforge.local\",\"password\":\"Admin@12345\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.user.role").value("ADMIN"))
                .andExpect(jsonPath("$.user.permissions.length()").value(7))
                .andReturn().getResponse().getContentAsString();

        String adminToken = objectMapper.readTree(adminLoginJson).get("token").asString();

        mvc.perform(get("/api/v1/admin/users")
                        .param("email", "alice@")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].email").value("alice@example.com"))
                .andExpect(jsonPath("$[0].accessCount").value(1))
                .andExpect(jsonPath("$[0].totalFeatures").value(7));

        mvc.perform(put("/api/v1/admin/users/{id}/permissions", aliceId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "permissions", List.of("SYMMETRIC_KEY", "TEST_TOKEN_BUILDER", "BATCH_KEY_GENERATION")))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessCount").value(3));

        // Newly granted permissions take effect immediately for Alice
        mvc.perform(post("/api/v1/jwt/sign")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"algorithm\":\"HS256\",\"claims\":{\"sub\":\"a\"},\"secret\":\"secret-at-least-32-bytes-long-testing\"}"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/keys/batch")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"bits\":256,\"type\":\"ALPHANUMERIC\",\"labels\":[\"dev\",\"prod\"]}"))
                .andExpect(status().isOk());

        // Still denied features not ticked by admin
        mvc.perform(post("/api/v1/keypairs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"algorithm\":\"ES256\"}"))
                .andExpect(status().isForbidden());
    }
}
