package com.packetanalyzer.api.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.packetanalyzer.api.dto.AnalysisRequest;
import com.packetanalyzer.api.dto.AnalysisResponse;
import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

@Service
public class AnalyzerService {
    private final ObjectMapper mapper;
    private final JdbcTemplate jdbc;
    private final Path root;
    private final String executable;
    private final String samplePcap;
    private final int maxUploadBytes;
    private final int maxConcurrent;
    private final long retentionHours;
    private final ThreadPoolExecutor executor;

    public AnalyzerService(ObjectMapper mapper, JdbcTemplate jdbc,
            @Value("${packet.analyzer.project-root}") String root,
            @Value("${packet.analyzer.executable}") String executable,
            @Value("${packet.analyzer.input-pcap}") String samplePcap,
            @Value("${packet.analyzer.max-upload-bytes:52428800}") int maxUploadBytes,
            @Value("${packet.analyzer.max-concurrent-jobs:2}") int maxConcurrent,
            @Value("${packet.analyzer.retention-hours:24}") long retentionHours,
            @Value("${packet.analyzer.max-queued-jobs:8}") int maxQueued) {
        this.mapper = mapper;
        this.jdbc = jdbc;
        this.root = Path.of(root).toAbsolutePath().normalize();
        this.executable = executable;
        this.samplePcap = samplePcap;
        this.maxUploadBytes = maxUploadBytes;
        this.maxConcurrent = maxConcurrent;
        this.retentionHours = retentionHours;
        this.executor = new ThreadPoolExecutor(maxConcurrent, maxConcurrent, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(maxQueued), new ThreadPoolExecutor.AbortPolicy());
    }

    public JobView submit(AnalysisRequest request, MultipartFile upload) throws IOException {
        String inputName = upload == null ? samplePcap : validateUpload(upload);
        String requestJson = mapper.writeValueAsString(request);
        String id = UUID.randomUUID().toString();
        Path dir = jobDirectory(id);
        Files.createDirectories(dir);
        boolean uploaded = upload != null;
        try {
            if (uploaded) upload.transferTo(dir.resolve("input.pcap").toFile());
            jdbc.update("INSERT INTO analysis_jobs(id,status,progress,stage,request_json,input_filename,created_at) VALUES(?,?,?,?,?,?,?)",
                    id, "QUEUED", 0, "Queued", requestJson, inputName, Timestamp.from(Instant.now()));
        } catch (IOException | RuntimeException ex) {
            deleteTree(dir);
            throw ex;
        }
        try {
            executor.execute(() -> executeJob(id, request, uploaded));
        } catch (java.util.concurrent.RejectedExecutionException ex) {
            jdbc.update("UPDATE analysis_jobs SET status='FAILED',stage='Queue full',error_message=?,completed_at=? WHERE id=?",
                    "Analysis queue is full; retry later", Timestamp.from(Instant.now()), id);
            deleteTree(dir);
            throw new IllegalStateException("Analysis queue is full; retry later");
        }
        return getJob(id);
    }

    public JobView getJob(String id) {
        List<JobView> rows = jdbc.query("SELECT id,status,progress,packets_processed,stage,error_message,response_json,input_filename,created_at,started_at,completed_at FROM analysis_jobs WHERE id=?",
                (rs, n) -> new JobView(rs.getString("id"), rs.getString("status"), rs.getInt("progress"), rs.getLong("packets_processed"), rs.getString("stage"),
                        rs.getString("error_message"), rs.getString("response_json"), rs.getString("input_filename"),
                        rs.getTimestamp("created_at").toInstant(), rs.getTimestamp("started_at") == null ? null : rs.getTimestamp("started_at").toInstant(),
                        rs.getTimestamp("completed_at") == null ? null : rs.getTimestamp("completed_at").toInstant()), id);
        return rows.isEmpty() ? null : rows.get(0);
    }

    public Resource resultFile(String id, String name) throws IOException {
        if (getJob(id) == null) return null;
        Path file = jobDirectory(id).resolve(name).normalize();
        if (!file.startsWith(jobDirectory(id))) throw new IOException("Invalid result path");
        return Files.exists(file) ? new FileSystemResource(file) : null;
    }

    public JsonNode latestReport() throws IOException {
        Path path = root.resolve("frontend/dashboard/report.json");
        if (!Files.exists(path)) throw new IOException("JSON report not found");
        return mapper.readTree(Files.readString(path));
    }

    private void executeJob(String id, AnalysisRequest request, boolean uploaded) {
        Process process = null;
        try {
            update(id, "RUNNING", 5, "Preparing capture", null, null, true);
            Path dir = jobDirectory(id);
            Path input = uploaded ? dir.resolve("input.pcap") : root.resolve(samplePcap).normalize();
            Path output = dir.resolve("output.pcap");
            Path report = dir.resolve("report.json");
            Path logPath = dir.resolve("analyzer.log");
            long size = Files.size(input);
            List<String> cmd = command(request, input, output, report);
            process = new ProcessBuilder(cmd).directory(root.toFile()).redirectErrorStream(true)
                    .redirectOutput(logPath.toFile()).start();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(300);
            while (!process.waitFor(400, TimeUnit.MILLISECONDS)) {
                if (System.nanoTime() > deadline) {
                    failJob(id, "Analysis exceeded the 300 second limit.");
                    return;
                }
                updateProgress(id, readProcessedPackets(logPath), "Analyzing " + humanSize(size));
            }
            String log = Files.readString(logPath, StandardCharsets.UTF_8);
            if (process.exitValue() != 0) {
                updateProgress(id, readProcessedPackets(logPath), "Reading capture");
                String marker = "[PCAP_ERROR] ";
                String reason = log.lines().filter(line -> line.startsWith(marker))
                        .map(line -> line.substring(marker.length())).findFirst()
                        .orElse("The analyzer could not complete the capture.");
                failJob(id, reason);
                return;
            }
            JsonNode reportJson = mapper.readTree(report.toFile());
            if (reportJson == null || !Files.isRegularFile(output) || Files.size(output) < 24) {
                failJob(id, "The analyzer did not produce a complete result.");
                return;
            }
            JsonNode packets = reportJson.path("packet_statistics");
            long total = packets.path("total_packets").asLong(-1);
            long bytes = packets.path("total_bytes").asLong(-1);
            if (total < 0 || bytes < 0 || 24 + 16 * total + bytes != size) {
                failJob(id, "The report does not account for the complete input capture.");
                return;
            }
            updateProgress(id, total, "Preparing report");
            AnalysisResponse response = new AnalysisResponse(true, "Analysis completed", cmd, reportJson, log);
            update(id, "COMPLETED", 100, "Completed", null, mapper.writeValueAsString(response), false);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            failJob(id, "Analysis interrupted.");
        } catch (Exception ex) {
            org.slf4j.LoggerFactory.getLogger(AnalyzerService.class).error("Analysis job {} failed", id, ex);
            failJob(id, "Unable to run the analyzer or read its output.");
        } finally {
            if (process != null && process.isAlive()) process.destroyForcibly();
        }
    }

    private void failJob(String id, String message) {
        update(id, "FAILED", 0, "Failed", message, null, false);
    }

    private long readProcessedPackets(Path log) throws IOException {
        String content = Files.readString(log, StandardCharsets.UTF_8);
        int marker = content.lastIndexOf("[PROGRESS_PACKETS] ");
        if (marker < 0) return 0;
        int start = marker + "[PROGRESS_PACKETS] ".length();
        int end = start;
        while (end < content.length() && Character.isDigit(content.charAt(end))) end++;
        try { return Long.parseLong(content.substring(start, end)); } catch (NumberFormatException ex) { return 0; }
    }

    private void updateProgress(String id, long packets, String stage) {
        jdbc.update("UPDATE analysis_jobs SET packets_processed=?,stage=? WHERE id=?", packets, stage, id);
    }

    private List<String> command(AnalysisRequest req, Path input, Path output, Path report) {
        List<String> c = new ArrayList<>();
        Path bin = Path.of(executable); c.add((bin.isAbsolute() ? bin : root.resolve(bin)).normalize().toString());
        c.add(input.toString()); c.add(output.toString());
        req.getBlockApps().forEach(v -> { c.add("--block-app"); c.add(v); });
        req.getBlockIps().forEach(v -> { c.add("--block-ip"); c.add(v); });
        req.getBlockDomains().forEach(v -> { c.add("--block-domain"); c.add(v); });
        c.add("--lbs"); c.add(String.valueOf(req.getLbs())); c.add("--fps"); c.add(String.valueOf(req.getFps())); c.add("--json-report"); c.add(report.toString());
        return c;
    }

    private void update(String id, String status, int progress, String stage, String error, String response, boolean start) {
        if (start) jdbc.update("UPDATE analysis_jobs SET status=?,progress=?,stage=?,started_at=? WHERE id=?", status, progress, stage, Timestamp.from(Instant.now()), id);
        else jdbc.update("UPDATE analysis_jobs SET status=?,progress=?,stage=?,error_message=?,response_json=?,completed_at=? WHERE id=?",
                status, progress, stage, error, response, "RUNNING".equals(status) ? null : Timestamp.from(Instant.now()), id);
    }

    @Scheduled(fixedDelayString = "${packet.analyzer.cleanup-interval-ms:3600000}")
    public void cleanupExpiredJobs() {
        Instant cutoff = Instant.now().minus(Duration.ofHours(retentionHours));
        List<String> expired = jdbc.query("SELECT id FROM analysis_jobs WHERE created_at < ? AND status IN ('COMPLETED','FAILED')",
                (rs, n) -> rs.getString(1), Timestamp.from(cutoff));
        for (String id : expired) {
            try { deleteTree(jobDirectory(id)); } catch (IOException ignored) { continue; }
            jdbc.update("DELETE FROM analysis_jobs WHERE id=?", id);
        }
    }

    private void deleteTree(Path dir) throws IOException {
        if (!Files.exists(dir)) return;
        try (var paths = Files.walk(dir)) { paths.sorted(java.util.Comparator.reverseOrder()).forEach(path -> { try { Files.deleteIfExists(path); } catch (IOException e) { throw new java.io.UncheckedIOException(e); } }); }
    }

    private Path jobDirectory(String id) {
        UUID.fromString(id);
        Path dir = root.resolve("runtime/jobs").resolve(id).normalize();
        if (!dir.startsWith(root.resolve("runtime/jobs"))) throw new IllegalArgumentException("Invalid job id");
        return dir;
    }

    private String validateUpload(MultipartFile file) throws IOException {
        if (file.isEmpty()) throw new IllegalArgumentException("The uploaded capture is empty.");
        if (file.getSize() > maxUploadBytes) {
            throw new IllegalArgumentException("Capture exceeds the " + humanSize(maxUploadBytes) + " upload limit.");
        }
        String name = file.getOriginalFilename();
        if (name == null) name = "capture.pcap";
        name = name.substring(Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')) + 1);
        if (name.length() > 255 || !name.toLowerCase(java.util.Locale.ROOT).endsWith(".pcap")) {
            throw new IllegalArgumentException("Choose a classic .pcap file. Convert PCAPNG before uploading.");
        }
        byte[] bytes;
        try (var input = file.getInputStream()) {
            bytes = input.readNBytes(24);
        }
        if (bytes.length < 24) throw new IllegalArgumentException("Incomplete PCAP global header.");
        ByteBuffer header = ByteBuffer.wrap(bytes);
        switch (header.getInt()) {
            case 0xa1b2c3d4 -> header.order(ByteOrder.BIG_ENDIAN);
            case 0xd4c3b2a1 -> header.order(ByteOrder.LITTLE_ENDIAN);
            default -> throw new IllegalArgumentException("Expected classic PCAP with microsecond timestamps.");
        }
        if (header.getShort(4) != 2 || header.getShort(6) != 4) {
            throw new IllegalArgumentException("Only PCAP version 2.4 is supported.");
        }
        if (header.getInt(16) == 0) throw new IllegalArgumentException("Invalid PCAP snapshot length.");
        if (header.getInt(20) != 1) throw new IllegalArgumentException("Only Ethernet captures are supported.");
        return name;
    }

    private String humanSize(long size) { return String.format("%.1f MB", size / 1048576.0); }

    @PreDestroy public void shutdown() { executor.shutdown(); }
    public record JobView(String id, String status, int progress, long packetsProcessed, String stage, String error, String responseJson,
                          String inputFilename, Instant createdAt, Instant startedAt, Instant completedAt) { }
}
