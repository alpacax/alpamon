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
	return []schema.Annotation{entsql.Annotation{Table: "identity_records"}}
}

func (IdentityRecord) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").Immutable(),
		field.String("scope").Unique().Immutable(),
		field.Enum("state").Values("reserved", "prepared", "sealed").Default("reserved"),
		field.Bytes("material_digest").Optional(),
		field.Bytes("body_digest").Optional(),
	}
}
