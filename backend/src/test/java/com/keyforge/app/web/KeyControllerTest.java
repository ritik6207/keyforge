package com.keyforge.app.web;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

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
class KeyControllerTest {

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
    void generatesKeyThatIsNeverCached() throws Exception {
        mvc.perform(post("/api/v1/keys")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"bits\":256,\"type\":\"ALPHANUMERIC\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.key").isNotEmpty())
                .andExpect(jsonPath("$.bits").value(256));
    }

    @Test
    void rejectsBadInput() throws Exception {
        for (String body : new String[] {
                "{}", "{\"bits\":8,\"type\":\"SYMBOLS\"}", "{\"bits\":33,\"type\":\"SYMBOLS\"}",
                "{\"bits\":256,\"type\":\"NOPE\"}"}) {
            mvc.perform(post("/api/v1/keys")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(body))
                    .andExpect(status().isBadRequest());
        }
    }

    @Test
    void listsSupportedAlgorithms() throws Exception {
        mvc.perform(get("/api/v1/algorithms")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(3))
                .andExpect(jsonPath("$[2].minimumBits").value(512));
    }

    @Test
    void generatesBatchKeysAndKeyPairsAndAnalyzesStrength() throws Exception {
        mvc.perform(post("/api/v1/keys/batch")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"bits\":256,\"type\":\"SYMBOLS\",\"labels\":[\"dev\",\"staging\",\"production\"]}"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.length()").value(3))
                .andExpect(jsonPath("$[0].label").value("dev"))
                .andExpect(jsonPath("$[2].label").value("production"));

        mvc.perform(post("/api/v1/keypairs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"algorithm\":\"ES256\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.algorithm").value("ES256"))
                .andExpect(jsonPath("$.privateKeyPem").isNotEmpty())
                .andExpect(jsonPath("$.publicKeyPem").isNotEmpty())
                .andExpect(jsonPath("$.publicJwk.crv").value("P-256"));

        mvc.perform(post("/api/v1/keys/analyze")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"secret\":\"secret\",\"encoding\":\"UTF8\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.label").value("Weak"))
                .andExpect(jsonPath("$.predictable").value(true));
    }
}
