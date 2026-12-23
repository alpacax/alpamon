CREATE TABLE identity_bindings (
  server_id TEXT NOT NULL PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  active_record TEXT NOT NULL,
  proposed_records JSON NOT NULL,
  candidate_record TEXT,
  case_id TEXT,
  replaced_by TEXT,
  secret_record TEXT,
  handoff_url TEXT,
  handoff_source TEXT,
  skip_cloud BOOL NOT NULL DEFAULT false
);
