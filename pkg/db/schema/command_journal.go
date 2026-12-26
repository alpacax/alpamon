package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/dialect/entsql"
	"entgo.io/ent/schema"
	"entgo.io/ent/schema/field"
)

// CommandJournal names every command that a protected installation accepted. A
// command with a row never starts again, whether or not it started.
type CommandJournal struct {
	ent.Schema
}

func (CommandJournal) Annotations() []schema.Annotation {
	return []schema.Annotation{entsql.Annotation{Table: "command_journal"}}
}

// Fields of the CommandJournal. Times are written in UTC, as in AccessEventOutbox.
func (CommandJournal) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").StorageKey("command_id").Immutable(),
		// The connection the command was meant for. No other one can deliver it.
		field.String("connection_id").Immutable(),
		field.Time("accepted_at").Immutable(),
	}
}
