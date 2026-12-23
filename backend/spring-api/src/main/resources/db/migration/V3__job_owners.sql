-- Pre-authentication records have no verifiable owner. Leave them inaccessible until cleanup.
ALTER TABLE analysis_jobs ADD COLUMN owner_id VARCHAR(64);
CREATE INDEX analysis_jobs_owner_latest_idx ON analysis_jobs(owner_id, completed_at DESC, id DESC)
    WHERE status='COMPLETED' AND uploaded IS FALSE;
