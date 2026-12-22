package io.cdpi.trustregistry.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Per-client fixed-window rate limit for the public authorisation query.
 * Apply at the application edge as a safety net; production ingress should also enforce a shared
 * rate limit because this in-memory limiter is local to one application instance.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class PublicAuthorizationRateLimitFilter extends OncePerRequestFilter {

    private static final String PATH = "/v1/authorizations/check";
    private static final int MAX_CLIENTS = 10_000;

    private record Window(long startMillis, AtomicInteger count) { }

    private final int limit;
    private final long windowMillis;
    private final ConcurrentHashMap<String, Window> windows = new ConcurrentHashMap<>();
    private final ObjectMapper mapper;

    public PublicAuthorizationRateLimitFilter(
            @Value("${registry.public-api.rate-limit-per-minute:120}") int limit,
            ObjectMapper mapper) {
        this.limit = Math.max(1, limit);
        this.windowMillis = 60_000L;
        this.mapper = mapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !PATH.equals(NoStoreCacheControlFilter.applicationPath(request))
                || !"GET".equalsIgnoreCase(request.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        long now = System.currentTimeMillis();
        String client = request.getRemoteAddr();
        Window window = windows.compute(client, (key, current) ->
                current == null || now - current.startMillis() >= windowMillis
                        ? new Window(now, new AtomicInteger()) : current);

        // Periodically remove expired clients and bound memory under high-cardinality traffic.
        if (windows.size() > MAX_CLIENTS) {
            windows.entrySet().removeIf(e -> now - e.getValue().startMillis() >= windowMillis);
            if (windows.size() > MAX_CLIENTS) {
                response.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
                response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
                mapper.writeValue(response.getOutputStream(), java.util.Map.of(
                        "title", "Rate limiter capacity reached",
                        "status", 503,
                        "detail", "Public query temporarily unavailable."));
                return;
            }
        }

        int count = window.count().incrementAndGet();
        if (count > limit) {
            long retryAfter = Math.max(1, (window.startMillis() + windowMillis - now + 999) / 1000);
            response.setStatus(429);
            response.setHeader("Retry-After", Long.toString(retryAfter));
            response.setHeader("Cache-Control", "no-store");
            response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
            mapper.writeValue(response.getOutputStream(), java.util.Map.of(
                    "title", "Too many requests",
                    "status", 429,
                    "detail", "Public authorisation query rate limit exceeded.",
                    "timestamp", Instant.now().toString()));
            return;
        }
        response.setHeader("X-RateLimit-Limit", Integer.toString(limit));
        response.setHeader("X-RateLimit-Remaining", Integer.toString(Math.max(0, limit - count)));
        chain.doFilter(request, response);
    }
}
