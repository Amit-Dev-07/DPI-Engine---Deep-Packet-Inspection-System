ALTER TABLE analysis_jobs
    ADD COLUMN IF NOT EXISTS packets_processed BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN uploaded BOOLEAN,
    ADD COLUMN heartbeat_at TIMESTAMPTZ;

-- Old rows lack a reliable upload flag. Never substitute sample data for an upload.
UPDATE analysis_jobs
SET status = 'FAILED', stage = 'Interrupted', completed_at = CURRENT_TIMESTAMP,
    error_message = 'Analysis interrupted during upgrade. Please resubmit your capture.'
WHERE status IN ('QUEUED', 'RUNNING');

UPDATE analysis_jobs SET completed_at = COALESCE(started_at, created_at)
WHERE completed_at IS NULL AND status IN ('COMPLETED', 'FAILED');

CREATE INDEX analysis_jobs_queue_idx ON analysis_jobs(created_at, id) WHERE status = 'QUEUED';
CREATE INDEX analysis_jobs_heartbeat_idx ON analysis_jobs(heartbeat_at) WHERE status = 'RUNNING';
CREATE INDEX analysis_jobs_retention_idx ON analysis_jobs(completed_at, id)
    WHERE status IN ('COMPLETED', 'FAILED');
