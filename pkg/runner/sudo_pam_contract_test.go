package runner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/exposure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type pamReplayResult uint8

const (
	pamReplayDeny pamReplayResult = iota
	pamReplayContinue
	pamReplayAllow
)

type pamReplayControl string

const (
	pamReplayTagged     pamReplayControl = "tagged installer"
	pamReplaySufficient pamReplayControl = "sufficient"
	pamReplayRequired   pamReplayControl = "required"
)

// replayPAMCheck maps a check reply and an approval reply to the client's result.
func replayPAMCheck(data []byte, patched bool, control pamReplayControl, approval []byte) pamReplayResult {
	frame, valid := pamReplayObject(data)
	tracked, boolean := frame["is_alpacon_user"].(bool)
	if !valid || !boolean {
		return replayPAMFailure(control, false) // PAM_AUTH_ERR
	}
	if !tracked {
		if unmatched, _ := frame["unmatched_session"].(bool); patched && unmatched {
			return replayPAMFailure(control, true) // sudo and sudo-i return PAM_ABORT
		}
		return replayPAMFailure(control, false) // PAM_USER_UNKNOWN
	}
	verdict, valid := pamReplayObject(approval)
	if approved, _ := verdict["approved"].(bool); !valid || !approved {
		return replayPAMFailure(control, true)
	}
	if control == pamReplayRequired {
		return pamReplayContinue
	}
	return pamReplayAllow
}

func replayPAMFailure(control pamReplayControl, abort bool) pamReplayResult {
	if control == pamReplayRequired || (control == pamReplayTagged && abort) {
		return pamReplayDeny
	}
	return pamReplayContinue
}

func pamReplayObject(data []byte) (map[string]any, bool) {
	var frame map[string]any
	err := json.Unmarshal(data, &frame)
	return frame, err == nil && frame != nil
}

// replayApprovalPlugin maps the bytes of an approval reply to the plugin's result.
func replayApprovalPlugin(data []byte, holdCapable, failOpen bool) pamReplayResult {
	if len(data) == 0 {
		if failOpen {
			return pamReplayAllow
		}
		return pamReplayDeny
	}
	if !holdCapable {
		frame, valid := pamReplayObject(data)
		if approved, _ := frame["approved"].(bool); valid && approved {
			return pamReplayAllow
		}
		return pamReplayDeny
	}

	final := false
	result := pamReplayDeny
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		frame, valid := pamReplayObject(line)
		if !valid || final {
			return pamReplayDeny
		}
		if approved, ok := frame["approved"].(bool); ok {
			final = true
			if approved {
				result = pamReplayAllow
			}
			continue
		}
		seconds, numeric := frame["wait_seconds"].(float64)
		ref, hasRef := frame["request_ref"].(string)
		if frame["type"] != "sudo_approval_pending" || !numeric || seconds <= 0 ||
			seconds != float64(int64(seconds)) || !hasRef || !validPAMHoldRef(ref) {
			return pamReplayDeny
		}
	}
	return result
}

func validPAMHoldRef(ref string) bool {
	digits := 0
	for index := range len(ref) {
		c := ref[index]
		if c == '-' {
			continue
		}
		if index > 64 || strings.IndexByte("0123456789abcdefABCDEF", c) < 0 {
			return false
		}
		digits++
	}
	return digits >= 8
}

func TestSudoSSSDResponseCompatibility(t *testing.T) {
	am := newTestAuthManager()
	id := sudoIdentity{
		processUID: "1001",
		validate:   func() bool { return true },
		process: sudoProcessView{onlyAlpaconGrant: func(int, string) (bool, string) {
			return true, exposure.SudoSSSDUnconfigured
		}},
	}

	// Earlier PAM clients use the unmatched verdict and supply their own message.
	check := &sudoDeadlineConn{}
	am.sendSudoCheck(check, IsAlpconRequest{}, nil, false, id)
	frame, valid := pamReplayObject(check.data)
	require.True(t, valid)
	require.Equal(t, false, frame["is_alpacon_user"])
	require.Equal(t, true, frame["unmatched_session"])
	require.Equal(t, true, frame["sssd_unconfigured"])
	assert.Equal(t, pamReplayDeny, replayPAMCheck(check.data, true, pamReplayTagged, nil))

	// The approval plugin can already display the hint on a denied command.
	approval := &sudoDeadlineConn{}
	am.sendLocalSudoApproval(approval, SudoApprovalRequest{}, id)
	frame, valid = pamReplayObject(approval.data)
	require.True(t, valid)
	require.Equal(t, false, frame["approved"])
	assert.Equal(t, sssdSudoDenial, frame["reason"])
	assert.Equal(t, sssdSudoDenial+". See https://docs.alpacax.com/use/work-sessions/terminal/troubleshoot-sudo/", frame["hint"])
	assert.Equal(t, pamReplayDeny, replayApprovalPlugin(approval.data, true, true))
}

func TestSudoPAMResponseContract(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		positive := &sudoDeadlineConn{}
		negative := &sudoDeadlineConn{}
		unmatched := &sudoDeadlineConn{}
		am.sendSudoCheck(positive, IsAlpconRequest{}, &SessionInfo{}, false, sudoIdentity{})
		am.sendSudoCheck(negative, IsAlpconRequest{}, nil, false, sudoIdentity{})
		am.sendSudoCheck(unmatched, IsAlpconRequest{}, nil, true, sudoIdentity{})
		approved := &sudoDeadlineConn{}
		denied := &sudoDeadlineConn{}
		am.sendSudoApprovalResponse(approved, SudoApprovalRequest{}, true, "Approved", "")
		am.sendSudoApprovalResponse(denied, SudoApprovalRequest{}, false, "No Authority", "")

		timeout := captureLifecycleReply(t, "timeout")
		expiry := captureLifecycleReply(t, "expiry")
		fenced := captureLifecycleReply(t, "fence")
		failed := captureLifecycleReply(t, "error")
		partial := captureLifecycleReply(t, "partial")
		closed := captureLifecycleReply(t, "closed")
		for _, data := range [][]byte{denied.data, timeout, expiry, fenced, failed} {
			frame, valid := pamReplayObject(data)
			require.True(t, valid, "a writable denial must be one complete object")
			require.Equal(t, false, frame["approved"])
		}
		require.Empty(t, closed)
		require.NotEmpty(t, partial)
		require.False(t, json.Valid(partial))
		interim := interimFrame(&sudoHold{ref: "ab12cd34", waitSeconds: 300})
		for _, patched := range []bool{false, true} {
			for _, failOpen := range []bool{false, true} {
				for _, control := range []pamReplayControl{pamReplayTagged, pamReplaySufficient, pamReplayRequired} {
					for _, row := range []struct {
						name              string
						current, release  []byte
						lifecycleApproval []byte
						isCheck, mustDeny bool
					}{
						{name: "positive check", current: positive.data, release: []byte(`{"is_alpacon_user":true}`), lifecycleApproval: approved.data, isCheck: true},
						{name: "negative check", current: negative.data, release: []byte(`{"is_alpacon_user":false}`), isCheck: true},
						{name: "unmatched check", current: unmatched.data, release: []byte(`{"is_alpacon_user":false}`), isCheck: true},
						{name: "approved", current: approved.data, release: []byte(`{"approved":true}`)},
						{name: "denied", current: denied.data, release: []byte(`{"approved":false}`), mustDeny: true},
						{name: "timeout", current: timeout, mustDeny: true},
						{name: "expiry", current: expiry, release: []byte(`{"approved":true}`), mustDeny: true},
						{name: "fence", current: fenced, release: []byte(`{"approved":true}`), mustDeny: true},
						{name: "deadline error", current: failed, release: []byte(`{"approved":true}`), mustDeny: true},
						{name: "closed socket", current: closed},
						{name: "partial frame", current: partial, release: []byte(`{"approved":tru`), mustDeny: true},
					} {
						label := fmt.Sprintf("%s: patched=%t failOpen=%t control=%s", row.name, patched, failOpen, control)
						if row.isCheck {
							got := replayPAMCheck(row.current, patched, control, row.lifecycleApproval)
							want := replayPAMCheck(row.release, patched, control, row.lifecycleApproval)
							assert.LessOrEqual(t, got, want, label)
							if row.name == "unmatched check" && patched && control == pamReplayTagged {
								assert.Equal(t, pamReplayDeny, got)
							} else {
								assert.Equal(t, want, got)
							}
							continue
						}
						for _, path := range []struct {
							hold   bool
							prefix []byte
						}{{}, {hold: true}, {hold: true, prefix: interim}} {
							got := replayApprovalPlugin(append(bytes.Clone(path.prefix), row.current...), path.hold, failOpen)
							want := replayApprovalPlugin(append(bytes.Clone(path.prefix), row.release...), path.hold, failOpen)
							assert.LessOrEqual(t, got, want, label)
							if row.mustDeny {
								assert.Equal(t, pamReplayDeny, got, label)
							} else {
								assert.Equal(t, want, got, label)
							}
						}
						got := replayPAMCheck(positive.data, patched, control, row.current)
						want := replayPAMCheck(positive.data, patched, control, row.release)
						assert.LessOrEqual(t, got, want, label+" (PAM-only)")
						if row.mustDeny && control == pamReplayTagged {
							assert.Equal(t, pamReplayDeny, got, label+" (PAM-only)")
						}
					}
				}
			}
		}
	})
}

func captureLifecycleReply(t *testing.T, mode string) []byte {
	t.Helper()
	registry := newWorkSessionRegistry(nil, nil)
	session := registry.session("work")
	session.known, session.state = true, workSessionActive
	session.expiresAt = time.Now().Add(time.Second)
	binding := &workSessionBinding{registry: registry, attribution: protocol.WorkSession{ID: "work"}}
	conn := &sudoDeadlineConn{stall: mode == "timeout", partial: mode == "partial", failSet: mode == "error"}
	req := newSudoRequest(conn, SudoApprovalRequest{RequestID: "44"})
	req.workSession, req.fence = binding, binding.sudoFence()
	switch mode {
	case "expiry":
		session.expiresAt = time.Now()
	case "fence":
		registry.invalidateAll()
	case "closed":
		client, agent := net.Pipe()
		require.NoError(t, client.Close())
		req.Connection = agent
	}
	err := newTestAuthManager().deliverVerdict(req, SudoApprovalResponse{Approved: true})
	if mode == "partial" || mode == "closed" {
		require.Error(t, err)
	} else {
		require.NoError(t, err)
	}
	return conn.data
}
