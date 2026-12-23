package com.packetanalyzer.api.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.packetanalyzer.api.dto.AnalysisRequest;
import com.packetanalyzer.api.dto.AnalysisResponse;
import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.StatementCallback;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

@Service
public class AnalyzerService {
    private static final Logger log = LoggerFactory.getLogger(AnalyzerService.class);
    private final JobStore jobs;
    private final ObjectMapper mapper;
    private final JdbcTemplate jdbc;
    private final Path root;
    private final Path executable;
    private final String samplePcap;
    private final int maxUploadBytes;
    private final Semaphore slots;
    private final long retentionHours;
    private final long staleSeconds;
    private final ExecutorService executor;

    public AnalyzerService(ObjectMapper mapper, JdbcTemplate jdbc, JobStore jobs,
            @Value("${packet.analyzer.project-root}") String root,
            @Value("${packet.analyzer.executable}") String executable,
            @Value("${packet.analyzer.input-pcap}") String samplePcap,
            @Value("${packet.analyzer.max-upload-bytes:52428800}") int maxUploadBytes,
            @Value("${packet.analyzer.max-concurrent-jobs:2}") int maxConcurrent,
            @Value("${packet.analyzer.retention-hours:24}") long retentionHours,
            @Value("${packet.analyzer.stale-seconds:120}") long staleSeconds) {
        if (retentionHours < 1 || staleSeconds < 10) throw new IllegalArgumentException("Invalid job time limits");
        this.jobs = jobs;
        this.mapper = mapper;
        this.jdbc = jdbc;
        this.root = Path.of(root).toAbsolutePath().normalize();
        this.executable = this.root.resolve(executable).normalize();
        this.samplePcap = samplePcap;
        this.maxUploadBytes = maxUploadBytes;
        this.slots = new Semaphore(maxConcurrent);
        this.staleSeconds = staleSeconds;
        this.retentionHours = retentionHours;
        this.executor = Executors.newFixedThreadPool(maxConcurrent);
    }

    public boolean isReady() {
        Path sample = root.resolve(samplePcap).normalize();
        if (!Files.isRegularFile(executable) || !Files.isExecutable(executable)
                || !Files.isRegularFile(sample) || !Files.isReadable(sample)) {
            log.warn("Readiness failed: analyzer executable or sample capture is unavailable");
            return false;
        }
        try {
            jdbc.execute((StatementCallback<Void>) statement -> {
                statement.setQueryTimeout(1);
                statement.execute("SELECT owner_id, uploaded, heartbeat_at, telemetry FROM analysis_jobs LIMIT 0");
                return null;
            });
            Path jobsDir = Files.createDirectories(root.resolve("runtime/jobs"));
            Path probe = Files.createTempFile(jobsDir, ".ready-", ".tmp");
            try {
                Files.write(probe, new byte[] {1});
            } finally {
                Files.deleteIfExists(probe);
            }
            return true;
        } catch (DataAccessException ex) {
            log.warn("Readiness failed: job database unavailable");
        } catch (IOException ex) {
            log.warn("Readiness failed: job storage unavailable");
        }
        return false;
    }

    public JobView submit(AnalysisRequest request, MultipartFile upload, String owner) throws IOException {
        request.normalizeRules();
        String inputName = upload == null ? samplePcap : validateUpload(upload);
        String requestJson = mapper.writeValueAsString(request);
        String id = UUID.randomUUID().toString();
        Path dir = jobDirectory(id);
        Files.createDirectories(dir.getParent());
        Files.createDirectory(dir);
        boolean uploaded = upload != null;
        try {
            if (uploaded) upload.transferTo(dir.resolve("input.pcap").toFile());
            jobs.enqueue(id, requestJson, inputName, uploaded, owner);
        } catch (IOException | RuntimeException ex) {
            removeJobFiles(dir);
            throw ex;
        }
        return getJob(id, owner);
    }

    @Scheduled(fixedDelayString = "${packet.analyzer.dispatch-interval-ms:1000}")
    public void dispatch() {
        while (!executor.isShutdown() && slots.tryAcquire()) {
            boolean handedOff = false;
            try {
                var next = jobs.claim();
                if (next.isEmpty()) return;
                JobStore.Work work = next.get();
                executor.execute(() -> {
                    try { executeJob(work); }
                    finally { slots.release(); }
                });
                handedOff = true;
            } finally {
                if (!handedOff) slots.release();
            }
        }
    }

    @Scheduled(fixedDelayString = "${packet.analyzer.recovery-interval-ms:30000}")
    public void recoverInterruptedJobs() {
        int count = jobs.recover(staleSeconds);
        if (count > 0) log.warn("Marked {} interrupted analyses as failed", count);
    }

    public record HistoryItem(String id, String inputFilename, boolean uploaded, Instant createdAt,
            String status, long packetsProcessed, int progress, String error, AnalysisRequest rules) {}
    public record HistoryPage(List<HistoryItem> items, boolean hasMore) {}

    public HistoryPage history(String owner, String query, String status, int page, int size) {
        if (page < 0 || size < 1 || size > 50 || query.length() > 255 || query.indexOf('\0') >= 0
                || !List.of("", "QUEUED", "RUNNING", "COMPLETED", "FAILED").contains(status)) {
            throw new IllegalArgumentException("Invalid search, status or page. Page sizes must be between 1 and 50.");
        }
        // Read one extra summary instead of counting every match or fetching full reports.
        var rows = jdbc.query("""
                SELECT id, input_filename, uploaded, created_at, status, packets_processed, progress, error_message, request_json
                FROM analysis_jobs
                WHERE owner_id=? AND (?='' OR status=?)
                  AND (?='' OR strpos(lower(input_filename), lower(?))>0 OR strpos(id, lower(?))>0)
                ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?
                """, (rs, n) -> {
                    try {
                        return new HistoryItem(rs.getString("id"), rs.getString("input_filename"),
                                rs.getBoolean("uploaded"), rs.getTimestamp("created_at").toInstant(),
                                rs.getString("status"), rs.getLong("packets_processed"), rs.getInt("progress"), rs.getString("error_message"),
                                mapper.readValue(rs.getString("request_json"), AnalysisRequest.class));
                    } catch (IOException ex) {
                        throw new IllegalStateException("Failed to read saved analysis settings", ex);
                    }
                }, owner, status, status, query, query, query, size + 1, (long) page * size);
        return new HistoryPage(rows.subList(0, Math.min(rows.size(), size)), rows.size() > size);
    }

    public JobView getJob(String id, String owner) {
        List<JobView> rows = jdbc.query("SELECT id,status,progress,packets_processed,stage,error_message,response_json,input_filename,created_at,started_at,completed_at,telemetry FROM analysis_jobs WHERE id=? AND owner_id=?",
                (rs, n) -> new JobView(rs.getString("id"), rs.getString("status"), rs.getInt("progress"), rs.getLong("packets_processed"), rs.getString("stage"),
                        rs.getString("error_message"), rs.getString("response_json"), rs.getString("input_filename"),
                        rs.getTimestamp("created_at").toInstant(), rs.getTimestamp("started_at") == null ? null : rs.getTimestamp("started_at").toInstant(),
                        rs.getTimestamp("completed_at") == null ? null : rs.getTimestamp("completed_at").toInstant(),
                        parseTelemetry(rs.getString("telemetry"))), id, owner);
        return rows.isEmpty() ? null : rows.get(0);
    }

    public Resource resultFile(String id, String name, String owner) throws IOException {
        if (getJob(id, owner) == null) return null;
        Path file = jobDirectory(id).resolve(name).normalize();
        if (!file.startsWith(jobDirectory(id))) throw new IOException("Invalid result path");
        return Files.exists(file) ? new FileSystemResource(file) : null;
    }

    public JsonNode latestReport(String owner) throws IOException {
        var rows = jdbc.queryForList("""
                SELECT response_json FROM analysis_jobs WHERE owner_id=? AND status='COMPLETED'
                AND uploaded IS FALSE AND response_json IS NOT NULL
                ORDER BY completed_at DESC, id DESC LIMIT 1
                """, String.class, owner);
        if (rows.isEmpty()) throw new IOException("No completed sample report");
        return mapper.readTree(rows.get(0)).path("report");
    }

    private void executeJob(JobStore.Work work) {
        String id = work.id();
        Process process = null;
        try {
            AnalysisRequest request = mapper.readValue(work.request(), AnalysisRequest.class);
            Path dir = jobDirectory(id);
            Path input = work.uploaded() ? dir.resolve("input.pcap") : root.resolve(samplePcap).normalize();
            if (!Files.isRegularFile(input)) {
                failJob(id, "The original capture is unavailable. Please resubmit the analysis.");
                return;
            }
            Files.createDirectories(dir);
            Path output = dir.resolve("output.pcap");
            Path report = dir.resolve("report.json");
            Path logPath = dir.resolve("analyzer.log");
            Path progressPath = dir.resolve("progress.log");
            long size = Files.size(input);
            List<String> cmd = command(request, input, output, report);
            ProcessBuilder builder = new ProcessBuilder(cmd).directory(root.toFile())
                    .redirectError(progressPath.toFile()).redirectOutput(logPath.toFile());
            // The native parser needs no application credentials. Keep Windows DLL lookup working.
            builder.environment().keySet().removeIf(key -> !key.equalsIgnoreCase("PATH")
                    && !key.equalsIgnoreCase("SystemRoot") && !key.equalsIgnoreCase("TEMP")
                    && !key.equalsIgnoreCase("TMP"));
            process = builder.start();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(300);
            try (var progress = new ProgressReader(progressPath, mapper)) {
                while (!process.waitFor(400, TimeUnit.MILLISECONDS)) {
                    if (System.nanoTime() > deadline) {
                        failJob(id, "Analysis exceeded the 300 second limit.");
                        return;
                    }
                    if (!jobs.heartbeat(id, progress.poll())) return;
                }
                if (!jobs.heartbeat(id, progress.poll())) return;
                if (process.exitValue() != 0) {
                    failJob(id, progress.error());
                    return;
                }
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
            AnalysisResponse response = new AnalysisResponse(true, "Analysis completed", cmd, reportJson, "");
            JsonNode workers = reportJson.path("thread_statistics").path("workers");
            long skipped = packets.path("skipped_packets").asLong(-1);
            if (skipped < 0 || skipped > total
                    || !validWorkers(workers.path("load_balancers"), request.getLbs(), total - skipped)
                    || !validWorkers(workers.path("fast_paths"), request.getLbs() * request.getFps(), total - skipped)) {
                failJob(id, "Worker counts do not reconcile with the capture. Check the analyzer version.");
                return;
            }
            var sample = mapper.createObjectNode().put("done", total).put("total", total).put("skipped", skipped);
            sample.set("workers", workers);
            jobs.complete(id, total, mapper.writeValueAsString(response), sample);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            failJob(id, "Analysis interrupted.");
        } catch (Exception ex) {
            log.error("Analysis job {} failed", id, ex);
            failJob(id, "Unable to run the analyzer or read its output.");
        } finally {
            if (process != null && process.isAlive()) process.destroyForcibly();
        }
    }

    private void failJob(String id, String message) {
        jobs.fail(id, message);
    }

    private boolean validWorkers(JsonNode workers, int expected, long remaining) {
        if (!workers.isArray() || workers.size() != expected) return false;
        for (int i = 0; i < expected; ++i) {
            JsonNode worker = workers.get(i);
            long count = worker.path("packets").asLong(-1);
            if (worker.path("id").asInt(-1) != i || count < 0 || count > remaining) return false;
            remaining -= count;
        }
        return remaining == 0;
    }

    private JsonNode parseTelemetry(String json) {
        if (json == null) return null;
        try { return mapper.readTree(json); }
        catch (IOException ex) { throw new IllegalStateException("Invalid progress snapshot", ex); }
    }

    private List<String> command(AnalysisRequest req, Path input, Path output, Path report) {
        List<String> c = new ArrayList<>();
        c.add(executable.toString());
        c.add(input.toString()); c.add(output.toString());
        c.add("--progress-json");
        req.getBlockApps().forEach(v -> { c.add("--block-app"); c.add(v); });
        req.getBlockIps().forEach(v -> { c.add("--block-ip"); c.add(v); });
        req.getBlockDomains().forEach(v -> { c.add("--block-domain"); c.add(v); });
        c.add("--lbs"); c.add(String.valueOf(req.getLbs())); c.add("--fps"); c.add(String.valueOf(req.getFps())); c.add("--json-report"); c.add(report.toString());
        return c;
    }

    @Scheduled(fixedDelayString = "${packet.analyzer.cleanup-interval-ms:3600000}")
    public void cleanupExpiredJobs() throws IOException {
        for (String id : jobs.expired(retentionHours)) {
            try {
                removeJobFiles(jobDirectory(id));
                jobs.removeExpired(id, retentionHours);
            } catch (IOException | RuntimeException ex) {
                log.warn("Could not expire job {}. Will retry next sweep.", id, ex);
            }
        }
        Path base = root.resolve("runtime/jobs");
        if (!Files.isDirectory(base, LinkOption.NOFOLLOW_LINKS)) return;
        Instant cutoff = Instant.now().minus(Duration.ofHours(retentionHours));
        try (var dirs = Files.newDirectoryStream(base)) {
            for (Path dir : dirs) {
                String id = dir.getFileName().toString();
                if (!id.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) continue;
                try {
                    if (Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)
                            && Files.getLastModifiedTime(dir).toInstant().isBefore(cutoff)
                            && !jobs.exists(id)) {
                        removeJobFiles(dir);
                    }
                } catch (IOException | RuntimeException ex) {
                    log.warn("Could not clean orphan directory {}", id, ex);
                }
            }
        }
    }

    private void removeJobFiles(Path dir) throws IOException {
        if (Files.notExists(dir, LinkOption.NOFOLLOW_LINKS)) return;
        if (Files.isSymbolicLink(dir.getParent()) || Files.isSymbolicLink(dir.getParent().getParent())
                || !Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Expected a job directory");
        }
        for (String file : List.of("input.pcap", "output.pcap", "report.json", "analyzer.log", "progress.log")) {
            Files.deleteIfExists(dir.resolve(file));
        }
        try (var pending = Files.newDirectoryStream(dir, ".dpi-output-*")) {
            for (Path folder : pending) {
                if (!Files.isDirectory(folder, LinkOption.NOFOLLOW_LINKS)) continue;
                Files.deleteIfExists(folder.resolve("output.pcap"));
                Files.deleteIfExists(folder);
            }
        }
        Files.deleteIfExists(dir);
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

    @PreDestroy
    public void shutdown() {
        executor.shutdownNow();
        try {
            if (!executor.awaitTermination(10, TimeUnit.SECONDS)) log.warn("Analysis workers still stopping");
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
    }
    public record JobView(String id, String status, int progress, long packetsProcessed, String stage, String error, String responseJson,
                          String inputFilename, Instant createdAt, Instant startedAt, Instant completedAt, JsonNode telemetry) { }
}
