package com.packetanalyzer.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers(disabledWithoutDocker = true)
class AnalysisJobPostgresEndToEndTest {
    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine");

    private final String token = UUID.randomUUID().toString();
    private final HttpClient client = HttpClient.newHttpClient();

    @Test
    void uploadedCaptureCompletesDownloadsAndSurvivesApiRestart() throws Exception {
        Path projectRoot = Path.of("../..").toAbsolutePath().normalize();
        Path capture = projectRoot.resolve("test_dpi.pcap");
        assertTrue(Files.isRegularFile(capture), "test_dpi.pcap must exist in the repository root");
        String executable = System.getProperty("os.name").toLowerCase().contains("win") ? "dpi_engine.exe" : "dpi_engine";
        assertTrue(Files.isRegularFile(projectRoot.resolve(executable)), "Build dpi_engine before running this test");

        ConfigurableApplicationContext app = start(projectRoot, executable);
        String baseUrl = baseUrl(app);
        String jobId;
        try {
            HttpResponse<String> submitted = upload(baseUrl, capture);
            assertEquals(202, submitted.statusCode(), submitted.body());
            jobId = mapperId(submitted.body());

            JsonJob completed = awaitCompletion(baseUrl, jobId);
            assertEquals("COMPLETED", completed.status);
            assertTrue(completed.packetsProcessed > 0, "engine should report packet progress");
            assertNotNull(completed.responseJson);

            HttpResponse<byte[]> report = getBytes(baseUrl + "/api/jobs/" + jobId + "/report");
            HttpResponse<byte[]> pcap = getBytes(baseUrl + "/api/jobs/" + jobId + "/pcap");
            assertEquals(200, report.statusCode());
            assertEquals(200, pcap.statusCode());
            assertTrue(new String(report.body(), StandardCharsets.UTF_8).contains("packet_statistics"));
            assertTrue(pcap.body().length > 24, "filtered PCAP should contain a global header");
        } finally {
            app.close();
        }

        try (ConfigurableApplicationContext restarted = start(projectRoot, executable)) {
            String restartedUrl = baseUrl(restarted);
            HttpResponse<String> persisted = get(restartedUrl + "/api/jobs/" + jobId);
            assertEquals(200, persisted.statusCode());
            assertTrue(persisted.body().contains("\"status\":\"COMPLETED\""));
            assertEquals(200, getBytes(restartedUrl + "/api/jobs/" + jobId + "/report").statusCode());
            assertEquals(200, getBytes(restartedUrl + "/api/jobs/" + jobId + "/pcap").statusCode());
        }
    }

    private ConfigurableApplicationContext start(Path root, String executable) {
        return new SpringApplicationBuilder(PacketAnalyzerApplication.class)
                .web(WebApplicationType.SERVLET)
                .run("--packet.security.keys=test:run:" + token, "--server.port=0", "--spring.datasource.url=" + POSTGRES.getJdbcUrl(),
                        "--spring.datasource.username=" + POSTGRES.getUsername(),
                        "--spring.datasource.password=" + POSTGRES.getPassword(),
                        "--spring.sql.init.mode=always", "--packet.analyzer.project-root=" + root,
                        "--packet.analyzer.executable=" + executable, "--packet.analyzer.input-pcap=test_dpi.pcap",
                        "--packet.analyzer.max-concurrent-jobs=1", "--packet.analyzer.max-queued-jobs=4",
                        "--packet.analyzer.retention-hours=24", "--packet.analyzer.cleanup-interval-ms=3600000");
    }

    private String baseUrl(ConfigurableApplicationContext context) {
        int port = ((WebServerApplicationContext) context).getWebServer().getPort();
        return "http://localhost:" + port;
    }

    private HttpResponse<String> upload(String baseUrl, Path capture) throws Exception {
        String boundary = "----dpi-test-" + UUID.randomUUID();
        byte[] file = Files.readAllBytes(capture);
        byte[] prefix = ("--" + boundary + "\r\nContent-Disposition: form-data; name=\"request\"\r\n" +
                "Content-Type: application/json\r\n\r\n{\"blockApps\":[],\"blockIps\":[],\"blockDomains\":[],\"lbs\":2,\"fps\":2}\r\n" +
                "--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test_dpi.pcap\"\r\n" +
                "Content-Type: application/vnd.tcpdump.pcap\r\n\r\n").getBytes(StandardCharsets.UTF_8);
        byte[] suffix = ("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8);
        byte[] body = new byte[prefix.length + file.length + suffix.length];
        System.arraycopy(prefix, 0, body, 0, prefix.length);
        System.arraycopy(file, 0, body, prefix.length, file.length);
        System.arraycopy(suffix, 0, body, prefix.length + file.length, suffix.length);
        HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/jobs"))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private JsonJob awaitCompletion(String baseUrl, String id) throws Exception {
        Instant deadline = Instant.now().plus(Duration.ofMinutes(5));
        while (Instant.now().isBefore(deadline)) {
            HttpResponse<String> response = get(baseUrl + "/api/jobs/" + id);
            assertEquals(200, response.statusCode(), response.body());
            JsonJob job = JsonJob.parse(response.body());
            if ("COMPLETED".equals(job.status) || "FAILED".equals(job.status)) return job;
            Thread.sleep(1000);
        }
        throw new AssertionError("Analysis job did not finish within five minutes");
    }

    private HttpResponse<String> get(String url) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(url)).header("Authorization", "Bearer " + token).GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<byte[]> getBytes(String url) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(url)).header("Authorization", "Bearer " + token).GET().build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private String mapperId(String body) throws Exception {
        return new com.fasterxml.jackson.databind.ObjectMapper().readTree(body).get("id").asText();
    }

    private static final class JsonJob {
        final String status;
        final long packetsProcessed;
        final String responseJson;
        JsonJob(String status, long packetsProcessed, String responseJson) {
            this.status = status; this.packetsProcessed = packetsProcessed; this.responseJson = responseJson;
        }
        static JsonJob parse(String json) throws Exception {
            var node = new com.fasterxml.jackson.databind.ObjectMapper().readTree(json);
            return new JsonJob(node.path("status").asText(), node.path("packetsProcessed").asLong(),
                    node.path("responseJson").isNull() ? null : node.path("responseJson").asText());
        }
    }
}
