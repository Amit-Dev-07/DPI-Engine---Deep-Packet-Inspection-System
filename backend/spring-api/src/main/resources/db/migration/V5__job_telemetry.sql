-- Existing jobs have no live telemetry. Their reports remain readable.
ALTER TABLE analysis_jobs ADD COLUMN telemetry JSONB;
