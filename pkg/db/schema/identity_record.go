package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
)

// IdentityRecord records the state of one set of local proof material.
type IdentityRecord struct {
	ent.Schema
}

func (IdentityRecord) Annotations() []schema.Annotation {
	return []schema.Annotation{entsql.Annotation{
		Table: "identity_records",
		Check: "(state IN ('reserved', 'prepared', 'sealed'))",
		Checks: map[string]string{
			"": `(
    (state = 'reserved' AND material_digest IS NULL AND body_digest IS NULL)
    OR (state = 'prepared' AND material_digest IS NOT NULL AND length(material_digest) = 32 AND body_digest IS NULL)
    OR (state = 'sealed' AND material_digest IS NOT NULL AND length(material_digest) = 32
      AND body_digest IS NOT NULL AND length(body_digest) = 32)
  )`,
		},
	}}
}

func (IdentityRecord) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable(),
		field.String("scope").Unique(),
		field.Enum("state").Values("reserved", "prepared", "sealed").Default("reserved"),
		field.Bytes("material_digest").Optional(),
		field.Bytes("body_digest").Optional(),
		// The workspace of a sealed registration whose result is not known yet.
		field.String("workspace_id").Optional(),
		// JSON of what tells the host that made a registration or a recovery key from
		// a copy. It is never sent.
		field.String("host_evidence").Optional(),
	}
}
