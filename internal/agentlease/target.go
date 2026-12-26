package agentlease

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	generationField = "host_generation"
	connectionField = "target_connection_id"
)

// ErrTarget means that a message is not meant for the connection it arrived on.
var ErrTarget = errors.New("agent_dispatch_target_invalid")

// Connection returns the ID of the primary connection that gave the grant.
func (g *Grant) Connection() string {
	if g == nil {
		return ""
	}
	connection, _, _ := strings.Cut(g.lease, ".")
	return connection
}

// CheckTarget reports whether the work in the named member of frame is meant for
// the connection of g. A protected installation takes only work that names its
// generation and connection. An unprotected one, whose grant is nil, takes only
// work that names neither. It does not look at the deadline of the grant.
func (g *Grant) CheckTarget(frame []byte, member string) error {
	target, err := readTarget(frame, member)
	switch {
	case g == nil && target.named:
		return fmt.Errorf("%w: the server is not protected", ErrTarget)
	case g == nil && Agent.Protected():
		return fmt.Errorf("%w: no connection delivered it", ErrTarget)
	case g == nil:
		return nil
	case err != nil:
		return fmt.Errorf("%w: %w", ErrTarget, err)
	case !target.named:
		return fmt.Errorf("%w: it names no target", ErrTarget)
	}
	var generation, connection *string
	if json.Unmarshal(target.generation, &generation) != nil || json.Unmarshal(target.connection, &connection) != nil ||
		generation == nil || connection == nil {
		return fmt.Errorf("%w: incomplete or malformed target", ErrTarget)
	}
	// The values of the grant are canonical and never empty.
	switch {
	case *generation != g.generation || g.generation == "":
		return fmt.Errorf("%w: another host generation", ErrTarget)
	case *connection != g.Connection() || *connection == "":
		return fmt.Errorf("%w: another connection", ErrTarget)
	}
	return nil
}

type frameTarget struct {
	named                  bool // the frame has at least one of the fields
	generation, connection json.RawMessage
}

// readTarget finds the target fields in every spelling that a later decoder
// would accept, and fails when a name occurs twice or in another case.
func readTarget(frame []byte, member string) (target frameTarget, err error) {
	seen := map[string]bool{}
	once := func(name, want string) {
		if name != want || seen[want] {
			err = errors.Join(err, fmt.Errorf("ambiguous %s", want))
		}
		seen[want] = true
	}
	malformed := eachMember(frame, func(name string, body json.RawMessage) {
		if !strings.EqualFold(name, member) {
			return
		}
		once(name, member)
		err = errors.Join(err, eachMember(body, func(name string, value json.RawMessage) {
			switch {
			case strings.EqualFold(name, generationField):
				once(name, generationField)
				target.named, target.generation = true, value
			case strings.EqualFold(name, connectionField):
				once(name, connectionField)
				target.named, target.connection = true, value
			}
		}))
	})
	return target, errors.Join(err, malformed)
}

// eachMember calls visit for every member of a JSON object, repeated ones too.
func eachMember(object []byte, visit func(name string, value json.RawMessage)) error {
	malformed := errors.New("malformed message")
	decoder := json.NewDecoder(bytes.NewReader(object))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return malformed
	}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return malformed
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return malformed
		}
		visit(name, value)
	}
	if _, err := decoder.Token(); err != nil || len(bytes.TrimSpace(object[decoder.InputOffset():])) != 0 {
		return malformed
	}
	return nil
}
