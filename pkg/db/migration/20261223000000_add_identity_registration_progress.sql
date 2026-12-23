ALTER TABLE identity_records ADD COLUMN workspace_id TEXT;
ALTER TABLE identity_bindings ADD COLUMN unconfigured BOOL NOT NULL DEFAULT false;
