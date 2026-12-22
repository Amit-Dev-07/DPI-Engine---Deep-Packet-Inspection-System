CREATE TABLE IF NOT EXISTS analysis_jobs (
  id VARCHAR(36) PRIMARY KEY,
  status VARCHAR(16) NOT NULL,
  progress INTEGER NOT NULL DEFAULT 0,
  packets_processed BIGINT NOT NULL DEFAULT 0,
  stage VARCHAR(80) NOT NULL,
  request_json TEXT NOT NULL,
  response_json TEXT,
  error_message TEXT,
  input_filename VARCHAR(255) NOT NULL,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL,
  started_at TIMESTAMP WITH TIME ZONE,
  completed_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS idx_analysis_jobs_created_at ON analysis_jobs(created_at);
