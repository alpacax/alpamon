ALTER TABLE identity_records ADD COLUMN workspace_id TEXT;
ALTER TABLE identity_records ADD COLUMN host_evidence TEXT;
ALTER TABLE identity_bindings ADD COLUMN unconfigured BOOL NOT NULL DEFAULT false;
ALTER TABLE identity_bindings ADD COLUMN given_up BOOL NOT NULL DEFAULT false;
ALTER TABLE identity_bindings ADD COLUMN recovery_record TEXT;
ALTER TABLE identity_bindings ADD COLUMN recovery_host TEXT;
