package com.packetanalyzer.api.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.packetanalyzer.api.dto.AnalysisRequest;
import com.packetanalyzer.api.service.AnalyzerService;
import jakarta.validation.Valid;
import java.io.IOException;
import java.time.Instant;
import java.util.Map;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestAttribute;
import com.packetanalyzer.api.security.ApiSecurityFilter;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api")
public class AnalysisController {
    private final AnalyzerService service;
    private final ObjectMapper mapper;
    public AnalysisController(AnalyzerService service, ObjectMapper mapper) { this.service = service; this.mapper = mapper; }

    @GetMapping("/health")
    public Map<String, String> health() { return Map.of("status", "UP", "service", "packet-analyzer-rest-api", "timestamp", Instant.now().toString()); }

    @GetMapping("/ready")
    public ResponseEntity<Map<String, String>> ready() {
        boolean ready = service.isReady();
        return ResponseEntity.status(ready ? 200 : 503)
                .cacheControl(org.springframework.http.CacheControl.noStore())
                .body(Map.of("status", ready ? "UP" : "DOWN"));
    }

    @GetMapping("/me")
    public Map<String, Object> identity(@RequestAttribute(ApiSecurityFilter.OWNER) String owner,
            @RequestAttribute("canRun") boolean canRun) {
        return Map.of("owner", owner, "canRun", canRun);
    }

    @GetMapping("/report")
    public ResponseEntity<?> latestReport(@RequestAttribute(ApiSecurityFilter.OWNER) String owner) {
        try { return ResponseEntity.ok(service.latestReport(owner)); }
        catch (IOException ex) { return ResponseEntity.status(404).body(Map.of("error", ex.getMessage())); }
    }

    @GetMapping("/rules/apps")
    public java.util.List<String> supportedApps() {
        return AnalysisRequest.SUPPORTED_APPS;
    }

    @GetMapping("/jobs")
    public ResponseEntity<?> history(@RequestAttribute(ApiSecurityFilter.OWNER) String owner,
            @RequestParam(defaultValue = "") String q, @RequestParam(defaultValue = "") String status,
            @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "10") int size) {
        try { return ResponseEntity.ok(service.history(owner, q.strip(), status, page, size)); }
        catch (IllegalArgumentException ex) { return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage())); }
    }

    @PostMapping("/jobs")
    public ResponseEntity<?> submit(@RequestAttribute(ApiSecurityFilter.OWNER) String owner,
                                    @Valid @RequestPart("request") AnalysisRequest request,
                                    @RequestPart(value = "file", required = false) MultipartFile file) {
        try { return ResponseEntity.accepted().body(service.submit(request, file, owner)); }
        catch (IllegalArgumentException ex) { return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage())); }
        catch (IllegalStateException ex) { return ResponseEntity.status(429).body(Map.of("error", ex.getMessage())); }
        catch (IOException ex) { return ResponseEntity.internalServerError().body(Map.of("error", "Could not save uploaded capture")); }
    }

    @PostMapping(value = "/jobs/json", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> submitJson(@RequestAttribute(ApiSecurityFilter.OWNER) String owner,
                                        @Valid @org.springframework.web.bind.annotation.RequestBody AnalysisRequest request) {
        try { return ResponseEntity.accepted().body(service.submit(request, null, owner)); }
        catch (IllegalArgumentException ex) { return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage())); }
        catch (IllegalStateException ex) { return ResponseEntity.status(429).body(Map.of("error", ex.getMessage())); }
        catch (IOException ex) { return ResponseEntity.internalServerError().body(Map.of("error", "Could not create analysis job")); }
    }

    @GetMapping("/jobs/{id}")
    public ResponseEntity<?> job(@PathVariable String id, @RequestAttribute(ApiSecurityFilter.OWNER) String owner) {
        try { var result = service.getJob(id, owner); return result == null ? ResponseEntity.notFound().build() : ResponseEntity.ok(result); }
        catch (IllegalArgumentException ex) { return ResponseEntity.notFound().build(); }
    }

    @GetMapping("/jobs/{id}/report")
    public ResponseEntity<?> report(@PathVariable String id, @RequestAttribute(ApiSecurityFilter.OWNER) String owner) {
        var job = service.getJob(id, owner);
        if (job == null) return ResponseEntity.notFound().build();
        if (!"COMPLETED".equals(job.status())) return ResponseEntity.status(409).body(Map.of("error", "Report is not ready"));
        if (job.responseJson() == null) return ResponseEntity.notFound().build();
        try {
            JsonNode report = mapper.readTree(job.responseJson()).path("report");
            if (!report.isObject()) return ResponseEntity.internalServerError().build();
            return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON)
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=analysis-" + job.id() + ".json")
                    .body(report);
        } catch (IOException ex) {
            return ResponseEntity.internalServerError().build();
        }
    }

    @GetMapping("/jobs/{id}/pcap")
    public ResponseEntity<?> pcap(@PathVariable String id, @RequestAttribute(ApiSecurityFilter.OWNER) String owner) {
        var job = service.getJob(id, owner);
        if (job == null) return ResponseEntity.notFound().build();
        if (!"COMPLETED".equals(job.status())) return ResponseEntity.status(409).body(Map.of("error", "Filtered PCAP is not ready"));
        try { Resource file = service.resultFile(id, "output.pcap", owner); return file == null ? ResponseEntity.notFound().build() : ResponseEntity.ok().contentType(MediaType.APPLICATION_OCTET_STREAM).header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=filtered-" + id + ".pcap").body(file); }
        catch (IOException ex) { return ResponseEntity.internalServerError().build(); }
    }
}
