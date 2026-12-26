package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
)

// ControlReceipt keeps the result of a Work Session control that a protected
// installation applied, to answer a repeat of it without applying it again.
type ControlReceipt struct {
	ent.Schema
}

func (ControlReceipt) Annotations() []schema.Annotation {
	return []schema.Annotation{entsql.Annotation{Table: "control_receipts"}}
}

// Fields of the ControlReceipt. Times are written in UTC, as in AccessEventOutbox.
func (ControlReceipt) Fields() []ent.Field {
	return []ent.Field{
		// The server, its host generation and the transition or Stop action.
		field.String("id").StorageKey("receipt_id").Immutable(),
		// The JSON body as posted.
		field.Bytes("result").Immutable(),
		field.Time("recorded_at").Immutable(),
	}
}
