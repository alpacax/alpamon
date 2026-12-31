package agentlease

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type targetVectors struct {
	Messages map[string]struct {
		Envelope     map[string]json.RawMessage
		TargetMember string `json:"target_member"`
	}
	Cases []struct {
		Name, Destination, Outcome string
		Assignment                 *struct {
			Generation string `json:"host_generation"`
			Connection string `json:"target_connection_id"`
		}
		TargetJSON string `json:"target_json"`
	}
}

func useProtection(t *testing.T, protected bool) {
	t.Helper()
	previous := Agent
	Agent = &Lease{protected: protected}
	t.Cleanup(func() { Agent = previous })
}

func TestTargetsMatchTheVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/dispatch.json")
	require.NoError(t, err)
	var fixture targetVectors
	require.NoError(t, json.Unmarshal(raw, &fixture))
	require.Len(t, fixture.Messages, 7)
	require.NotEmpty(t, fixture.Cases)
	for name, message := range fixture.Messages {
		for _, tc := range fixture.Cases {
			t.Run(name+" "+tc.Name, func(t *testing.T) {
				useProtection(t, tc.Destination == "protected")
				var grant *Grant
				if tc.Assignment != nil {
					grant = Agent.Install("vector", tc.Assignment.Connection+".secret", tc.Assignment.Generation, Now().Add(time.Minute))
				}
				// A struct would drop the duplicate names that some cases have.
				body := strings.TrimSuffix(strings.TrimSpace(string(message.Envelope[message.TargetMember])), "}")
				if fields := strings.Trim(tc.TargetJSON, "{}"); fields != "" {
					if strings.TrimSpace(body) != "{" {
						body += ","
					}
					body += fields
				}
				frame := `{"query":` + string(message.Envelope["query"]) + `,"` + message.TargetMember + `":` + body + "}}"
				require.True(t, json.Valid([]byte(frame)), frame)
				err := grant.CheckTarget([]byte(frame), message.TargetMember)
				if tc.Outcome == "accept" {
					assert.NoError(t, err)
				} else {
					assert.ErrorContains(t, err, tc.Outcome)
				}
			})
		}
	}
}

const (
	targetConnection = "01234567-89ab-cdef-0123-456789abcdef"
	targetPair       = `"host_generation":"1","target_connection_id":"` + targetConnection + `"`
)

func TestATargetCannotHideFromTheCheck(t *testing.T) {
	useProtection(t, true)
	grant := Agent.Install("vector", targetConnection+".secret", "1", Now().Add(time.Minute))
	other := strings.ReplaceAll(targetPair, `"1"`, `"2"`)
	for name, frame := range map[string]string{
		"another case":         `{"command":{` + targetPair + `,"Host_Generation":"2"}}`,
		"only another case":    `{"command":{"HOST_GENERATION":"1","target_connection_id":"` + targetConnection + `"}}`,
		"duplicate connection": `{"command":{` + targetPair + `,"target_connection_id":"` + targetConnection + `"}}`,
		"duplicate envelope":   `{"command":{` + targetPair + `},"command":{"id":"x"}}`,
		"envelope case":        `{"command":{` + targetPair + `},"Command":{` + other + `}}`,
		"outside the member":   `{` + targetPair + `,"command":{"id":"x"}}`,
		"null member":          `{"command":null}`,
		"no member":            `{"query":"command"}`,
		"truncated":            `{"command":{` + targetPair + `}`,
	} {
		assert.ErrorIs(t, grant.CheckTarget([]byte(frame), "command"), ErrTarget, name)
	}
	assert.NoError(t, grant.CheckTarget([]byte(`{"command":{"id":"x",`+targetPair+`}}`), "command"))
	var none *Grant
	assert.ErrorIs(t, none.CheckTarget([]byte(`{"command":{"id":"x"}}`), "command"), ErrTarget, "a protected agent without a grant")

	useProtection(t, false)
	for _, frame := range []string{
		`{"command":{"id":"x","Target_Connection_ID":null}}`, `{"Command":{"HOST_generation":"1"}}`,
	} {
		assert.ErrorIs(t, none.CheckTarget([]byte(frame), "command"), ErrTarget, frame)
	}
	// Whatever else an unprotected agent gets, the old path decides.
	for _, frame := range []string{``, `[]`, `{"command":{"id":"x"},"command":{"id":"y"}}`, `{"command":`, `{` + targetPair + `}`} {
		assert.NoError(t, none.CheckTarget([]byte(frame), "command"), frame)
	}
}
