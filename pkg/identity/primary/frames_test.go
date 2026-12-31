package primary

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type vectors struct {
	SocketPath string `json:"socket_path"`
	Frames     map[string]struct {
		Direction string
		Envelope  struct {
			Query string
			Data  map[string]any
		}
	}
	Renewals []struct {
		Name          string
		RequestSentMS int `json:"request_sent_ms"`
		OldDeadlineMS int `json:"old_deadline_ms"`
		Events        []struct {
			AtMS      int `json:"at_ms"`
			Socket    string
			Accepted  bool
			Overrides map[string]any
		}
	}
	Invalid []struct{ Name, Frame, Packet string }
}

func readVectors(t *testing.T) (result vectors) {
	t.Helper()
	data, err := os.ReadFile("testdata/frames.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &result))
	return result
}

func parseByName(name string, data members) error {
	var err error
	switch name {
	case "admitted":
		_, err = parseAdmitted(data)
	case "grant_renewed":
		_, _, err = parseRenewed(data)
	case "liveness_challenge":
		_, err = parseLiveness(data)
	case "overlap_challenge":
		_, err = parseOverlap(data)
	}
	return err
}

func TestFramesMatchTheVectors(t *testing.T) {
	fixture := readVectors(t)
	assert.Equal(t, fixture.SocketPath, connectPath)
	for name, vector := range fixture.Frames {
		if vector.Direction != "backhaul_to_agent" {
			continue
		}
		packet, err := json.Marshal(map[string]any{"query": vector.Envelope.Query, "data": vector.Envelope.Data})
		require.NoError(t, err)
		query, data, err := parseFrame(packet)
		require.NoError(t, err)
		assert.Equal(t, name, query)
		require.NoError(t, parseByName(query, data), name)
		for field := range data {
			for _, broken := range []json.RawMessage{nil, json.RawMessage("null")} {
				changed := maps.Clone(data)
				if changed[field] = broken; broken == nil {
					delete(changed, field)
				}
				assert.Error(t, parseByName(query, changed), "%s without %s", name, field)
			}
		}
	}
	for _, vector := range fixture.Invalid {
		if fixture.Frames[vector.Frame].Direction != "backhaul_to_agent" {
			continue
		}
		query, data, err := parseFrame([]byte(vector.Packet))
		assert.Equal(t, vector.Frame, query, vector.Name)
		if err == nil {
			err = parseByName(query, data)
		}
		assert.Error(t, err, vector.Name)
	}

	sent := func(name string, data any) {
		t.Helper()
		packet, err := json.Marshal(frame(name, data))
		require.NoError(t, err)
		want, err := json.Marshal(map[string]any{"query": "identity." + name, "data": fixture.Frames[name].Envelope.Data})
		require.NoError(t, err)
		assert.JSONEq(t, string(want), string(packet))
	}
	text := func(name, field string) string { return fixture.Frames[name].Envelope.Data[field].(string) }
	sent("grant_renew", renewal{
		text("grant_renew", "connection_id"), text("grant_renew", "host_generation"), text("grant_renew", "nonce"),
	})
	key := func(name string) string {
		raw, err := base64.StdEncoding.DecodeString(text(name, "claim_public_key"))
		require.NoError(t, err)
		value, err := wireKey(identity.Key{PublicKey: base64.RawURLEncoding.EncodeToString(raw)})
		require.NoError(t, err)
		return value
	}
	sent("liveness_response", liveness{
		text("liveness_response", "probe_id"), text("liveness_response", "connection_id"),
		text("liveness_response", "host_generation"), text("liveness_response", "nonce"), key("liveness_response"),
	})
	sent("overlap_ack", overlap{text("overlap_ack", "probe_id"), text("overlap_ack", "nonce"), key("overlap_ack")})
}

func TestRenewalsMatchTheVectors(t *testing.T) {
	fixture := readVectors(t)
	request := fixture.Frames["grant_renew"].Envelope.Data
	for _, tc := range fixture.Renewals {
		t.Run(tc.Name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				begin, start := time.Now(), agentlease.Now()
				at := func(ms int) agentlease.Instant { return start.Add(time.Duration(ms) * time.Millisecond) }
				var lease agentlease.Lease
				lease.Protect()
				current := &link{
					connection: request["connection_id"].(string), generation: request["host_generation"].(string),
					deadline: at(tc.OldDeadlineMS), grant: lease.Install("", "", "1", at(tc.OldDeadlineMS)),
					end: time.AfterFunc(time.Hour, func() {}),
				}
				current.pending = &pendingRenewal{
					nonce: request["nonce"].(string), sent: at(tc.RequestSentMS), accepted: make(chan time.Duration, 1),
					expires: agentlease.Earlier(at(tc.OldDeadlineMS), at(tc.RequestSentMS).Add(admissionLimit)),
				}
				pending := current.pending
				replacement := &link{connection: "b0fbd978-0d96-4fa8-9214-1bd1fa39fdc3", generation: "1"}
				for _, event := range tc.Events {
					// Not by an Instant: it also reads the system's own clocks, which can wake this test just before the deadline.
					time.Sleep(time.Until(begin.Add(time.Duration(event.AtMS) * time.Millisecond)))
					data := maps.Clone(fixture.Frames["grant_renewed"].Envelope.Data)
					maps.Copy(data, event.Overrides)
					raw, err := json.Marshal(data)
					require.NoError(t, err)
					fields, err := parseMembers(raw)
					require.NoError(t, err)
					if event.Socket == "replacement" {
						_ = replacement.renewed(fields)
						continue
					}
					if err := current.renewed(fields); err != nil {
						current.grant.End()
					}
					select {
					case <-pending.accepted:
						assert.True(t, event.Accepted)
						assert.True(t, current.grant.Live())
						assert.Equal(t, at(tc.RequestSentMS).Add(30*time.Second), current.deadline)
					default:
						assert.False(t, event.Accepted)
					}
				}
			})
		})
	}
}

func TestOtherMessagesAreNotIdentityMessages(t *testing.T) {
	for _, message := range []string{
		``, `{`, `[]`, `{"query":"command"}`, `{"query":"command","reason":"identity."}`, `{"query":7,"reason":"identity."}`,
		`{"query":"identity.admitted"} trailing`,
		`{"query":"identity.admitted","padding":"` + strings.Repeat("x", maxFrameSize) + `"}`,
	} {
		query, _, err := parseFrame([]byte(message))
		require.NoError(t, err)
		assert.Empty(t, query)
	}
	for _, message := range []string{`{"query":"identity.admitted"}`, `{"query":"identity.admitted","data":null}`, `{"query":"identity.admitted","data":[]}`} {
		query, _, err := parseFrame([]byte(message))
		require.Error(t, err)
		assert.Equal(t, "admitted", query)
	}
	query, data, err := parseFrame([]byte(`{"query":"identity.overlap_challenge","data":{"probe_id":"546ba4d2-bdd3-4a14-b347-b352dfbb1ef3","nonce":"YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn8=","later":{"a":1}}}`))
	require.NoError(t, err)
	require.NoError(t, parseByName(query, data), "a field of a later version must not break the exchange")
}

func TestAGrantStaysInItsRange(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		"1": time.Millisecond, "45000": 45 * time.Second,
		"0": 0, "-1": 0, "45001": 0, "1e3": 0,
		"18446744073710": 0, // in nanoseconds this wraps to less than a millisecond
	} {
		got, err := members{"grant_ms": []byte(raw)}.grant("grant_ms")
		assert.Equal(t, want, got, raw)
		assert.Equal(t, want == 0, err != nil, raw)
	}
}
