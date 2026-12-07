package com.keyforge.app.config;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "keyforge")
public record KeyForgeProperties(RateLimit rateLimit, Cors cors, Security security) {

    public KeyForgeProperties {
        if (rateLimit == null) {
            rateLimit = new RateLimit(true, 120, 30, false);
        }
        if (cors == null) {
            cors = new Cors(List.of());
        }
        if (security == null) {
            security = new Security("", 28_800L, "admin@keyforge.local", "Admin@12345", "user@keyforge.local", "User@12345");
        }
    }

    public record RateLimit(
            boolean enabled,
            int requestsPerMinute,
            int burstCapacity,
            boolean trustForwardedFor) {

        public RateLimit {
            if (requestsPerMinute <= 0) requestsPerMinute = 120;
            if (burstCapacity <= 0) burstCapacity = 30;
        }
    }

    public record Cors(List<String> allowedOrigins) {
        public Cors {
            allowedOrigins = allowedOrigins == null ? List.of() : List.copyOf(allowedOrigins);
        }
    }

    public record Security(
            String jwtSecret,
            long tokenTtlSeconds,
            String seedAdminEmail,
            String seedAdminPassword,
            String seedUserEmail,
            String seedUserPassword) {

        public Security {
            if (tokenTtlSeconds <= 0) tokenTtlSeconds = 28_800L;
            if (seedAdminEmail == null || seedAdminEmail.isBlank()) seedAdminEmail = "admin@keyforge.local";
            if (seedAdminPassword == null || seedAdminPassword.isBlank()) seedAdminPassword = "Admin@12345";
            if (seedUserEmail == null || seedUserEmail.isBlank()) seedUserEmail = "user@keyforge.local";
            if (seedUserPassword == null || seedUserPassword.isBlank()) seedUserPassword = "User@12345";
        }
    }
}
