CREATE TABLE identity_bindings (
  server_id TEXT NOT NULL PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  active_record TEXT NOT NULL,
  proposed_records JSON NOT NULL,
  candidate_record TEXT,
  case_id TEXT,
  replaces_server TEXT,
  secret_record TEXT,
  skip_cloud BOOL NOT NULL DEFAULT false
);
