package com.packetanalyzer.api.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

// The analyzer writes only progress and diagnostics to stderr. Keep the
// incomplete tail between polls, including when a snapshot spans two writes.
final class ProgressReader implements AutoCloseable {
    private static final String PREFIX = "[PROGRESS] ";
    private static final String ERROR = "[PCAP_ERROR] ";
    private final ObjectMapper mapper;
    private final InputStream stream;
    private final byte[] buffer = new byte[8192];
    private final StringBuilder line = new StringBuilder();
    private boolean overflow;
    private JsonNode latest;
    private String error = "The analyzer could not complete the capture.";

    ProgressReader(Path path, ObjectMapper mapper) throws IOException {
        this.mapper = mapper;
        stream = Files.newInputStream(path);
    }

    JsonNode poll() throws IOException {
        int count;
        while ((count = stream.read(buffer)) > 0) {
            String chunk = new String(buffer, 0, count, StandardCharsets.US_ASCII);
            for (int i = 0; i < count; i++) {
                char c = chunk.charAt(i);
                if (c == '\n') {
                    if (!overflow) consume(line.toString());
                    line.setLength(0);
                    overflow = false;
                } else if (line.length() >= 65536) {
                    overflow = true;
                } else if (c != '\r') {
                    line.append(c);
                }
            }
        }
        return latest;
    }

    private void consume(String value) throws IOException {
        if (value.startsWith(ERROR)) {
            error = value.substring(ERROR.length());
        } else if (value.startsWith(PREFIX)) {
            JsonNode sample = mapper.readTree(value.substring(PREFIX.length()));
            long done = sample.path("done").asLong(-1);
            long total = sample.path("total").asLong(-1);
            if (done >= 0 && done <= total && sample.path("workers").isObject()
                    && (latest == null || (total == latest.path("total").asLong()
                    && done >= latest.path("done").asLong()))) {
                latest = sample;
            }
        }
    }

    String error() { return error; }

    @Override
    public void close() throws IOException { stream.close(); }
}
