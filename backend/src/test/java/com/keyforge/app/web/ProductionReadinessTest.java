package com.keyforge.app.web;

import static org.hamcrest.Matchers.containsString;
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
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@TestPropertySource(properties = {
        "keyforge.rate-limit.enabled=true",
        "keyforge.rate-limit.burst-capacity=3",
        "keyforge.rate-limit.requests-per-minute=60",
        "management.endpoint.health.show-details=always"
})
class ProductionReadinessTest {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private ObjectMapper objectMapper;

    private String adminToken;

    @BeforeEach
    void authenticate() throws Exception {
        String json = mvc.perform(post("/api/v1/auth/login")
                        .with(req -> {
                            req.setRemoteAddr("10.0.0.10");
                            return req;
                        })
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"admin@keyforge.local\",\"password\":\"Admin@12345\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        adminToken = objectMapper.readTree(json).get("token").asString();
    }

    @Test
    void exposesHealthProbesAndCryptoIndicator() throws Exception {
        mvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.components.crypto.status").value("UP"));

        mvc.perform(get("/actuator/health/liveness"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));

        mvc.perform(get("/actuator/health/readiness"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void emitsSecurityHeadersAndCorrelationIdAndEnforcesRateLimit() throws Exception {
        mvc.perform(get("/api/v1/algorithms")
                        .with(req -> {
                            req.setRemoteAddr("10.0.0.50");
                            return req;
                        })
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .header("X-Request-Id", "req-abc-123"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Request-Id", "req-abc-123"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("X-RateLimit-Remaining", "2"));

        mvc.perform(get("/api/v1/algorithms")
                        .with(req -> {
                            req.setRemoteAddr("10.0.0.50");
                            return req;
                        })
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/algorithms")
                        .with(req -> {
                            req.setRemoteAddr("10.0.0.50");
                            return req;
                        })
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/algorithms")
                        .with(req -> {
                            req.setRemoteAddr("10.0.0.50");
                            return req;
                        })
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"))
                .andExpect(jsonPath("$.title").value("Too Many Requests"))
                .andExpect(jsonPath("$.detail", containsString("Rate limit exceeded")));

        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
    }

    @Test
    void returnsProblemDetailsWithoutStackTracesOnMalformedJson() throws Exception {
        mvc.perform(post("/api/v1/keys")
                        .with(req -> {
                            req.setRemoteAddr("10.0.0.99");
                            return req;
                        })
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{bad-json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Bad Request"))
                .andExpect(jsonPath("$.detail").value("Failed to read request"));
    }
}
