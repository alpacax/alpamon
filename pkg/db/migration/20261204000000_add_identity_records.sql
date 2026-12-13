CREATE TABLE identity_records (
  id TEXT NOT NULL PRIMARY KEY,
  scope TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'reserved'
    CHECK (state IN ('reserved', 'prepared', 'sealed')),
  material_digest BLOB,
  body_digest BLOB,
  CHECK (
    (state = 'reserved' AND material_digest IS NULL AND body_digest IS NULL)
    OR (state = 'prepared' AND material_digest IS NOT NULL AND length(material_digest) = 32 AND body_digest IS NULL)
    OR (state = 'sealed' AND material_digest IS NOT NULL AND length(material_digest) = 32
      AND body_digest IS NOT NULL AND length(body_digest) = 32)
  )
);
CREATE UNIQUE INDEX identity_records_scope_key ON identity_records(scope);
