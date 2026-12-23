package com.packetanalyzer.api.service;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
public class JobStore {
    private final JdbcTemplate jdbc;
    private final int capacity;

    public JobStore(JdbcTemplate jdbc,
            @Value("${packet.analyzer.max-concurrent-jobs:2}") int workers,
            @Value("${packet.analyzer.max-queued-jobs:8}") int queue) {
        if (workers < 1 || queue < 0) throw new IllegalArgumentException("Invalid job limits");
        this.jdbc = jdbc;
        this.capacity = Math.addExact(workers, queue);
    }

    @Transactional
    public void enqueue(String id, String request, String filename, boolean uploaded, String owner) {
        jdbc.execute("SELECT pg_advisory_xact_lock(71420, 1)");
        int active = jdbc.queryForObject(
                "SELECT count(*) FROM analysis_jobs WHERE status IN ('QUEUED','RUNNING')", Integer.class);
        if (active >= capacity) throw new IllegalStateException("Analysis queue is full. Retry later.");
        jdbc.update("""
                INSERT INTO analysis_jobs(id,status,stage,request_json,input_filename,uploaded,owner_id,created_at)
                VALUES (?, 'QUEUED', 'Queued', ?, ?, ?, ?, CURRENT_TIMESTAMP)
                """, id, request, filename, uploaded, owner);
    }

    public record Work(String id, String request, boolean uploaded) {}

    public Optional<Work> claim() {
        return jdbc.query("""
                UPDATE analysis_jobs SET status='RUNNING', stage='Counting records', progress=0,
                    started_at=CURRENT_TIMESTAMP, heartbeat_at=CURRENT_TIMESTAMP
                WHERE id = (SELECT id FROM analysis_jobs WHERE status='QUEUED'
                            ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED)
                RETURNING id, request_json, uploaded
                """, (rs, row) -> new Work(rs.getString(1), rs.getString(2), rs.getBoolean(3)))
                .stream().findFirst();
    }

    public boolean heartbeat(String id, JsonNode sample) {
        if (sample == null) {
            return jdbc.update("UPDATE analysis_jobs SET heartbeat_at=CURRENT_TIMESTAMP WHERE id=? AND status='RUNNING'", id) == 1;
        }
        long done = sample.path("done").asLong();
        long total = sample.path("total").asLong();
        int percent = total == 0 ? 0 : (int) Math.min(99, done * 100 / total);
        return jdbc.update("""
                UPDATE analysis_jobs SET heartbeat_at=CURRENT_TIMESTAMP,
                    packets_processed=?, progress=?, stage=?, telemetry=CAST(? AS jsonb)
                WHERE id=? AND status='RUNNING'
                """, done, percent, done == total ? "Finalizing output" : "Processing records",
                sample.toString(), id) == 1;
    }

    public void complete(String id, long packets, String response, JsonNode sample) {
        jdbc.update("""
                UPDATE analysis_jobs SET status='COMPLETED', stage='Completed', progress=100,
                    packets_processed=?, response_json=?, telemetry=CAST(? AS jsonb), completed_at=CURRENT_TIMESTAMP
                WHERE id=? AND status='RUNNING'
                """, packets, response, sample.toString(), id);
    }

    public void fail(String id, String message) {
        jdbc.update("""
                UPDATE analysis_jobs SET status='FAILED', stage='Failed',
                    error_message=?, completed_at=CURRENT_TIMESTAMP
                WHERE id=? AND status='RUNNING'
                """, message, id);
    }

    public int recover(long staleSeconds) {
        return jdbc.update("""
                UPDATE analysis_jobs SET status='FAILED', stage='Interrupted',
                    error_message='Analysis interrupted. Please resubmit the capture.',
                    completed_at=CURRENT_TIMESTAMP
                WHERE status='RUNNING' AND (heartbeat_at IS NULL OR
                    heartbeat_at < CURRENT_TIMESTAMP - (? * INTERVAL '1 second'))
                """, staleSeconds);
    }

    public List<String> expired(long hours) {
        return jdbc.queryForList("""
                SELECT id FROM analysis_jobs WHERE status IN ('COMPLETED','FAILED')
                AND completed_at < CURRENT_TIMESTAMP - (? * INTERVAL '1 hour')
                ORDER BY completed_at, id
                """, String.class, hours);
    }

    public void removeExpired(String id, long hours) {
        jdbc.update("""
                DELETE FROM analysis_jobs WHERE id=? AND status IN ('COMPLETED','FAILED')
                AND completed_at < CURRENT_TIMESTAMP - (? * INTERVAL '1 hour')
                """, id, hours);
    }

    public boolean exists(String id) {
        return Boolean.TRUE.equals(jdbc.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM analysis_jobs WHERE id=?)", Boolean.class, id));
    }
}
