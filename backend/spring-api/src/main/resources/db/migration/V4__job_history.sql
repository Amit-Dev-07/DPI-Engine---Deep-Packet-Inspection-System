CREATE INDEX analysis_jobs_owner_history_idx
    ON analysis_jobs (owner_id, created_at DESC, id DESC);
