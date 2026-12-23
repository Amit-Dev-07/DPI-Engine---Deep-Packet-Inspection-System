package com.packetanalyzer.api.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

public class AnalysisRequest {
    // Canonical names accepted by DPIEngine::blockApp in src/types.cpp.
    public static final List<String> SUPPORTED_APPS = List.of(
            "Amazon", "Apple", "Cloudflare", "Discord", "DNS", "Facebook", "GitHub", "Google",
            "HTTP", "HTTPS", "Instagram", "Microsoft", "Netflix", "QUIC", "Spotify", "Telegram",
            "TikTok", "TLS", "Twitter/X", "Unknown", "WhatsApp", "YouTube", "Zoom");
    private static final Pattern OCTET = Pattern.compile("0|[1-9][0-9]{0,2}");
    private static final Pattern LABEL = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");
    private static final int MAX_RULES = 32;

    private List<String> blockApps = new ArrayList<>();
    private List<String> blockIps = new ArrayList<>();
    private List<String> blockDomains = new ArrayList<>();

    @Min(1)
    @Max(16)
    private int lbs = 2;

    @Min(1)
    @Max(16)
    private int fps = 2;

    public void normalizeRules() {
        blockApps = clean(blockApps).stream().map(value -> SUPPORTED_APPS.stream()
                .filter(name -> name.equalsIgnoreCase(value)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Choose a supported application.")))
                .distinct().toList();
        blockIps = clean(blockIps).stream().distinct().toList();
        for (String value : blockIps) {
            String[] parts = value.split("\\.", -1);
            if (parts.length != 4) throw invalidIp();
            for (String part : parts) {
                if (!OCTET.matcher(part).matches() || Integer.parseInt(part) > 255) throw invalidIp();
            }
        }
        blockDomains = clean(blockDomains).stream().map(v -> v.toLowerCase(Locale.ROOT)).distinct().toList();
        for (String value : blockDomains) {
            String host = value.startsWith("*.") ? value.substring(2) : value;
            if (host.length() > 253 || !host.contains(".") || host.matches("[0-9.]+")) throw invalidDomain();
            for (String label : host.split("\\.", -1)) {
                if (!LABEL.matcher(label).matches()) throw invalidDomain();
            }
        }
    }

    private static List<String> clean(List<String> values) {
        if (values.size() > MAX_RULES) throw new IllegalArgumentException("Use at most 32 rules per category.");
        if (values.stream().anyMatch(v -> v == null || v.isBlank() || v.length() > 255)) {
            throw new IllegalArgumentException("Rules must have 1 to 255 characters.");
        }
        return values.stream().map(String::strip).toList();
    }

    private static IllegalArgumentException invalidIp() {
        return new IllegalArgumentException("Use source IPv4 addresses such as 192.168.1.50, without a prefix or leading zeros.");
    }

    private static IllegalArgumentException invalidDomain() {
        return new IllegalArgumentException("Use hostnames like example.com or *.example.com without URLs, ports or paths.");
    }

    public List<String> getBlockApps() {
        return blockApps;
    }

    public void setBlockApps(List<String> blockApps) {
        this.blockApps = blockApps == null ? new ArrayList<>() : blockApps;
    }

    public List<String> getBlockIps() {
        return blockIps;
    }

    public void setBlockIps(List<String> blockIps) {
        this.blockIps = blockIps == null ? new ArrayList<>() : blockIps;
    }

    public List<String> getBlockDomains() {
        return blockDomains;
    }

    public void setBlockDomains(List<String> blockDomains) {
        this.blockDomains = blockDomains == null ? new ArrayList<>() : blockDomains;
    }

    public int getLbs() {
        return lbs;
    }

    public void setLbs(int lbs) {
        this.lbs = lbs;
    }

    public int getFps() {
        return fps;
    }

    public void setFps(int fps) {
        this.fps = fps;
    }
}
