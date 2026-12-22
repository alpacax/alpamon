package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
)

// IdentityBinding names the keys this installation holds for one server. A
// server without a row here is not protected and gets no identity data.
type IdentityBinding struct {
	ent.Schema
}

func (IdentityBinding) Annotations() []schema.Annotation {
	return []schema.Annotation{entsql.Annotation{Table: "identity_bindings"}}
}

// Fields of the IdentityBinding. Every *_record field holds an identity_records ID.
func (IdentityBinding) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").StorageKey("server_id").Immutable(),
		field.String("workspace_id").Immutable(),
		field.String("active_record"),
		// Keys proposed since the last admission, oldest first. The server may
		// already have accepted any of them.
		field.Strings("proposed_records").Default([]string{}),
		field.String("candidate_record").Optional(),
		field.String("case_id").Optional(),
		// Set until the first admission after this server replaced another one
		// in the configuration.
		field.String("replaces_server").Optional(),
		field.String("secret_record").Optional(),
		field.Bool("skip_cloud").Default(false).Immutable(),
	}
}
