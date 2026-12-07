package com.keyforge.app.web;

import com.keyforge.app.config.KeyForgeProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.ObjectMapper;

/** In-memory per-IP token-bucket rate limiter for API endpoints. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class RateLimitFilter extends OncePerRequestFilter {

    private static final int MAX_TRACKED_CLIENTS = 10_000;
    private static final long STALE_ENTRY_NANOS = 10L * 60 * 1_000_000_000L;

    private final KeyForgeProperties.RateLimit config;
    private final ObjectMapper objectMapper;
    private final ConcurrentHashMap<String, TokenBucket> buckets = new ConcurrentHashMap<>();

    public RateLimitFilter(KeyForgeProperties properties, ObjectMapper objectMapper) {
        this.config = properties.rateLimit();
        this.objectMapper = objectMapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (!config.enabled()) {
            return true;
        }
        return request.getRequestURI().startsWith("/actuator");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (buckets.size() > MAX_TRACKED_CLIENTS) {
            pruneStaleBuckets(System.nanoTime());
        }

        String clientKey = resolveClientIp(request);
        double refillPerNano = config.requestsPerMinute() / 60_000_000_000.0;
        TokenBucket bucket = buckets.computeIfAbsent(
                clientKey, ignored -> new TokenBucket(config.burstCapacity()));

        long now = System.nanoTime();
        ConsumptionResult result = bucket.tryConsume(now, config.burstCapacity(), refillPerNano);
        response.setHeader("X-RateLimit-Remaining", String.valueOf(result.remaining()));

        if (!result.allowed()) {
            long retrySeconds = Math.max(1L, result.retryAfterSeconds());
            response.setHeader("Retry-After", String.valueOf(retrySeconds));
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());

            ProblemDetail problem = ProblemDetail.forStatusAndDetail(
                    HttpStatus.TOO_MANY_REQUESTS,
                    "Rate limit exceeded. Try again in " + retrySeconds + "s.");
            problem.setTitle("Too Many Requests");
            problem.setInstance(URI.create(request.getRequestURI()));
            response.getWriter().write(objectMapper.writeValueAsString(problem));
            return;
        }

        chain.doFilter(request, response);
    }

    private String resolveClientIp(HttpServletRequest request) {
        if (config.trustForwardedFor()) {
            String forwarded = request.getHeader("X-Forwarded-For");
            if (forwarded != null && !forwarded.isBlank()) {
                int comma = forwarded.indexOf(',');
                String first = (comma >= 0 ? forwarded.substring(0, comma) : forwarded).trim();
                if (!first.isEmpty()) {
                    return first;
                }
            }
        }
        String remote = request.getRemoteAddr();
        return remote == null ? "unknown" : remote;
    }

    private void pruneStaleBuckets(long now) {
        buckets.entrySet().removeIf(entry -> now - entry.getValue().lastAccessNanos() > STALE_ENTRY_NANOS);
    }

    private record ConsumptionResult(boolean allowed, int remaining, long retryAfterSeconds) {
    }

    private static final class TokenBucket {
        private double tokens;
        private long lastRefillNanos;
        private long lastAccessNanos;

        TokenBucket(int initialTokens) {
            long now = System.nanoTime();
            this.tokens = initialTokens;
            this.lastRefillNanos = now;
            this.lastAccessNanos = now;
        }

        synchronized ConsumptionResult tryConsume(long now, int capacity, double refillPerNano) {
            long elapsed = Math.max(0L, now - lastRefillNanos);
            tokens = Math.min(capacity, tokens + elapsed * refillPerNano);
            lastRefillNanos = now;
            lastAccessNanos = now;
            if (tokens >= 1.0) {
                tokens -= 1.0;
                return new ConsumptionResult(true, (int) Math.floor(tokens), 0);
            }
            double deficit = 1.0 - tokens;
            long retryAfter = (long) Math.ceil((deficit / refillPerNano) / 1_000_000_000.0);
            return new ConsumptionResult(false, 0, retryAfter);
        }

        synchronized long lastAccessNanos() {
            return lastAccessNanos;
        }
    }
}
