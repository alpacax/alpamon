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
		// The server that an approved claim put in place of this one. The row then
		// has no keys and only keeps an old configuration from being used.
		field.String("replaced_by").Optional(),
		// The credential that a claim gave, until the configuration holds it.
		field.String("secret_record").Optional(),
		// The URL of the server that gave it. It belongs in no other configuration.
		field.String("handoff_url").Optional(),
		// The server that the configuration names until it holds the credential.
		field.String("handoff_source").Optional(),
		field.Bool("skip_cloud").Default(false).Immutable(),
		// Set until the server first admits this registration.
		field.Bool("unconfigured").Default(false),
		// Set when such a registration was given up. It is never finished then, but
		// it still belongs to the host that made it.
		field.Bool("given_up").Default(false),
		// A key that the server accepts only after an administrator entered it, and
		// the JSON fingerprint of the host that made it.
		field.String("recovery_record").Optional(),
		field.String("recovery_host").Optional(),
	}
}
