CREATE TABLE command_journal (
  command_id TEXT NOT NULL PRIMARY KEY,
  connection_id TEXT NOT NULL,
  accepted_at DATETIME NOT NULL
);
CREATE TABLE control_receipts (
  receipt_id TEXT NOT NULL PRIMARY KEY,
  result BLOB NOT NULL,
  recorded_at DATETIME NOT NULL
);
