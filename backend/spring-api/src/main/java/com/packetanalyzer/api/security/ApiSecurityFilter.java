package com.packetanalyzer.api.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsUtils;
import org.springframework.web.cors.DefaultCorsProcessor;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public final class ApiSecurityFilter extends OncePerRequestFilter {
    public static final String OWNER = "authenticatedOwner";
    private static final Set<String> PUBLIC = Set.of("/", "/index.html", "/app.js", "/styles.css",
            "/favicon.ico", "/api/health", "/api/ready");
    private final DefaultCorsProcessor processor = new DefaultCorsProcessor();
    private final CorsConfiguration cors = new CorsConfiguration();
    private final RequestLimits failures = new RequestLimits();
    private final RequestLimits requests = new RequestLimits();
    private final List<Key> keys = new ArrayList<>();
    private final int writes;
    private final int reads;
    private final int invalid;

    private record Key(String owner, boolean canRun, byte[] token) {}

    public ApiSecurityFilter(@Value("${packet.security.keys}") String configuredKeys,
            @Value("${packet.security.origins}") String origins,
            @Value("${packet.security.submissions-per-minute}") int writes,
            @Value("${packet.security.reads-per-minute}") int reads,
            @Value("${packet.security.failures-per-minute}") int invalid) {
        if (Math.min(writes, Math.min(reads, invalid)) < 1) {
            throw new IllegalArgumentException("API limits must be positive");
        }
        this.writes = writes;
        this.reads = reads;
        this.invalid = invalid;
        for (String entry : configuredKeys.split(",", -1)) {
            String[] fields = entry.trim().split(":", -1);
            if (fields.length != 3 || !fields[0].matches("[a-zA-Z0-9_-]{1,64}")
                    || !Set.of("read", "run").contains(fields[1])
                    || !fields[2].matches("[a-zA-Z0-9_-]{32,128}")) {
                throw new IllegalArgumentException("Set ANALYZER_API_KEYS to owner:run|read:token entries");
            }
            byte[] token = fields[2].getBytes(StandardCharsets.US_ASCII);
            if (match(token) != null) throw new IllegalArgumentException("Duplicate API token");
            keys.add(new Key(fields[0], fields[1].equals("run"), token));
        }
        if (!origins.isBlank()) {
            for (String value : origins.split(",", -1)) {
                URI origin = URI.create(value.trim());
                if (origin.getHost() == null || origin.getUserInfo() != null || origin.getQuery() != null
                        || origin.getFragment() != null || !origin.getPath().isEmpty()
                        || !Set.of("https", "http").contains(origin.getScheme())) {
                    throw new IllegalArgumentException("Use exact HTTP(S) origins without paths");
                }
                cors.addAllowedOrigin(origin.toString());
            }
        }
        cors.setAllowedMethods(List.of("GET", "POST", "HEAD"));
        cors.setAllowedHeaders(List.of("Authorization", "Content-Type", "Cache-Control", "Pragma"));
        cors.setExposedHeaders(List.of("Retry-After"));
        cors.setAllowCredentials(false);
        cors.setMaxAge(600L);
    }

    private Key match(byte[] token) {
        Key result = null;
        for (Key key : keys) {
            if (MessageDigest.isEqual(key.token(), token)) result = key;
        }
        return result;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
            FilterChain chain) throws IOException, ServletException {
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Frame-Options", "DENY");
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Cache-Control", "no-store");
        if (!processor.processRequest(cors, request, response) || CorsUtils.isPreFlightRequest(request)) return;

        String method = request.getMethod();
        boolean read = method.equals("GET") || method.equals("HEAD");
        if (read && PUBLIC.contains(request.getServletPath())) {
            chain.doFilter(request, response);
            return;
        }
        String header = request.getHeader("Authorization");
        Key key = header != null && header.regionMatches(true, 0, "Bearer ", 0, 7)
                && header.length() <= 135
                ? match(header.substring(7).getBytes(StandardCharsets.US_ASCII)) : null;
        if (key == null) {
            if (limited(response, failures.retryAfter(request.getRemoteAddr(), invalid))) return;
            response.setHeader("WWW-Authenticate", "Bearer");
            error(response, 401, "A valid API key is required.");
            return;
        }
        if (!read && (!key.canRun() || !method.equals("POST"))) {
            error(response, 403, "This key does not allow this operation.");
            return;
        }
        String bucket = (read ? "read:" : "submit:") + key.owner();
        if (limited(response, requests.retryAfter(bucket, read ? reads : writes))) return;
        request.setAttribute(OWNER, key.owner());
        request.setAttribute("canRun", key.canRun());
        chain.doFilter(request, response);
    }

    private boolean limited(HttpServletResponse response, long retry) throws IOException {
        if (retry == 0) return false;
        response.setHeader("Retry-After", Long.toString(retry));
        error(response, 429, "Too many requests.");
        return true;
    }

    private void error(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + message + "\"}");
    }
}
