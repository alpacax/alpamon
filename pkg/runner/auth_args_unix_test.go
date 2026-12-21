//go:build linux || darwin

package runner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRelay(t *testing.T) {
	data, err := os.ReadFile("../../testdata/args.json")
	require.NoError(t, err)
	var fixtures []struct {
		Name    string          `json:"name"`
		Command string          `json:"command"`
		Args    json.RawMessage `json:"args"`
	}
	require.NoError(t, json.Unmarshal(data, &fixtures))

	// The fixture escapes DEL. The plugin emits it as a literal byte.
	const (
		controlFixtureName = "newline, C0 control and DEL"
		controlCommandJSON = `"p a\nb \u0001 ` + "\x7f" + `"`
		controlArgsJSON    = `["p","a\nb","\u0001","` + "\x7f" + `"]`
		pluginFramePrefix  = `{"type":"sudo_approval","username":"alice","groupname":"alpacon","pid":44,"ppid":4300`
		pluginFrameSuffix  = `,"is_alpacon_user":null,"session_id":"","request_id":"44","runas_user":"root","args":` + controlArgsJSON + `}`
		htmlArg            = "<>&\xe2\x80\xa8\xe2\x80\xa9"
		htmlArgsJSON       = `["p","` + htmlArg + `"]`
		htmlPostArg        = `\u003c\u003e\u0026\u2028\u2029`
		invalidUTF8Args    = `["p","` + "\xff\xff" + `"]`
		unpairedHighArgs   = `["p","\ud800\ud800"]`
	)
	type relayCase struct {
		name, fields, command, args                string
		pluginFrame, postCommandJSON, postArgsJSON string
		denied, expanded                           bool
	}
	cases := []relayCase{
		{name: "empty list", fields: `,"args":[]`, args: "[]"},
		{name: "empty command and list", fields: `,"command":"","args":[]`, args: "[]"},
		{name: "neither field"},
		{name: "null command", fields: `,"command":null,"args":["p"]`},
		{name: "null command with empty list", fields: `,"command":null,"args":[]`},
		{name: "null command with empty word", fields: `,"command":null,"args":[""]`},
		{name: "empty command disagrees", fields: `,"command":"","args":["p"]`},
		{name: "disagreement", fields: `,"command":"p ","args":["p"]`, command: "p "},
		{name: "invalid UTF-8 with command", fields: `,"command":"p ��","args":` + invalidUTF8Args, command: "p ��"},
		{name: "invalid UTF-8 without command", fields: `,"args":` + invalidUTF8Args, denied: true},
		{name: "escaped replacement characters", fields: `,"args":["p","\ufffd\ufffd"]`, command: "p ��", args: `["p","��"]`},
		{name: "unpaired high surrogates with command", fields: `,"command":"p ��","args":` + unpairedHighArgs, command: "p ��"},
		{name: "unpaired high surrogates without command", fields: `,"args":` + unpairedHighArgs, denied: true},
		{name: "unpaired low surrogates", fields: `,"args":["p","\uDC00\udfff"]`, denied: true},
		{name: "escaped surrogate pair", fields: `,"args":["p","\ud83d\uDe00"]`, command: "p 😀", args: `["p","😀"]`},
		{name: "literal surrogate escape text", fields: `,"args":["p","\\ud800"]`, command: `p \ud800`, args: `["p","\\ud800"]`},
		{
			name: "HTML and Unicode separator escapes", fields: `,"args":` + htmlArgsJSON,
			command: "p " + htmlArg, args: htmlArgsJSON,
			postCommandJSON: `"p ` + htmlPostArg + `"`, postArgsJSON: `["p","` + htmlPostArg + `"]`,
		},
	}

	for _, invalid := range []struct{ name, args string }{
		{"null list", "null"}, {"string", `"p"`}, {"object", "{}"}, {"number", "7"},
		{"number element", "[7]"}, {"null element", "[null]"},
		{"NUL", `["p\u0000"]`}, {"single replacement character", `["�"]`},
		{"lowercase hex", `["�a0"]`},
	} {
		fields := `,"args":` + invalid.args
		cases = append(cases,
			relayCase{name: invalid.name + " with command", fields: `,"command":"p"` + fields, command: "p"},
			relayCase{name: invalid.name + " without command", fields: fields, denied: true},
		)
	}
	for _, fixture := range fixtures {
		command, err := json.Marshal(fixture.Command)
		require.NoError(t, err)
		args := string(fixture.Args)
		caseWithCommand := relayCase{
			name: fixture.Name + " with command", fields: `,"command":` + string(command), command: fixture.Command,
		}
		if args != "null" {
			caseWithCommand.fields += `,"args":` + args
			caseWithCommand.args = args
			if fixture.Name == controlFixtureName {
				caseWithCommand.pluginFrame = pluginFramePrefix + `,"command":` + controlCommandJSON + pluginFrameSuffix
				caseWithCommand.postCommandJSON, caseWithCommand.postArgsJSON = controlCommandJSON, controlArgsJSON
			}
			derived := caseWithCommand
			derived.name = fixture.Name + " without command"
			derived.fields = `,"args":` + args
			if fixture.Name == controlFixtureName {
				derived.pluginFrame = pluginFramePrefix + pluginFrameSuffix
			}
			cases = append(cases, derived)
		}
		cases = append(cases, caseWithCommand)
	}

	ampersands := strings.Repeat("&", 1000)
	expanded := relayCase{
		name: "POST encoding expands the frame", command: "p " + ampersands,
		args: `["p","` + ampersands + `"]`, expanded: true,
	}
	expanded.fields = `,"command":"` + expanded.command + `","args":` + expanded.args
	cases = append(cases, expanded)

	for _, route := range []struct{ name, path, key, id string }{
		{TrackerKindWebsh, "/api/websh/sessions/" + holdTestSession + "/sudo-approval/", "session_id", holdTestSession},
		{TrackerKindCommand, "/api/sudo/approval/", "command_id", "command-123"},
	} {
		t.Run(route.name, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						api := &fakeAlpacon{approvalBody: "{}"}
						am := newHoldTestManager(t, api)
						if route.name == TrackerKindCommand {
							owner := am.pidToSessionMap[holdTestPPID]
							owner.Kind, owner.SessionID, owner.CommandID = TrackerKindCommand, "", route.id
						}
						req := holdTestRequest("44", false)
						frame := []byte(tc.pluginFrame)
						if tc.pluginFrame == "" {
							frame = sudoArgsFrame(t, req, tc.fields)
						}
						if tc.expanded {
							require.Less(t, len(frame), 8192)
						}
						pc, _ := startPAMFrame(t, am, frame, nil)
						synctest.Wait()
						if tc.denied {
							<-pc.done
							assertAuthDenial(t, []byte(pc.output(t)))
							assert.Empty(t, api.recorded())
							return
						}

						posts := api.recorded()
						require.Len(t, posts, 1)
						post := posts[0]
						assert.Equal(t, route.path, post.path)
						assert.Equal(t, route.id, post.body[route.key])
						assert.Equal(t, tc.command, post.body["command"])
						if tc.args == "" {
							assert.NotContains(t, post.body, "args")
						} else {
							var wantArgs []any
							require.NoError(t, json.Unmarshal([]byte(tc.args), &wantArgs))
							assert.Equal(t, wantArgs, post.body["args"])
						}
						if tc.expanded {
							assert.Greater(t, len(post.raw), 8192)
						}
						if tc.postCommandJSON != "" {
							nonce, ok := post.body["approval_nonce"].(string)
							require.True(t, ok, "POST approval_nonce must be a string")
							want := fmt.Sprintf(`{"approval_nonce":%q,"request_id":"44","type":"sudo_approval",`+
								`"username":"alice","groupname":"alpacon","pid":44,"ppid":4300,"command":%s,`+
								`"is_alpacon_user":true,%q:%q,"runas_user":"root","args":%s}`,
								nonce, tc.postCommandJSON, route.key, route.id, tc.postArgsJSON)
							assert.Equal(t, want, string(post.raw))
						}

						verdict := serverVerdict(req, true, "")
						verdict.Command = tc.command
						if route.name == TrackerKindCommand {
							verdict.SessionID, verdict.CommandID = "", route.id
						}
						require.NoError(t, am.HandleSudoApprovalResponse(verdict))
						assert.Equal(t, marshalResponse(t, verdict), pc.output(t))
					})
				})
			}
		})
	}
}

func TestSplit(t *testing.T) {
	const prefix = `{"args":["`
	const suffix = `"],"type":"sudo_approval"}`
	argsFrame := func(size int) string {
		return prefix + strings.Repeat("a", size-len(prefix)-len(suffix)) + suffix
	}
	const legacy = `{"type":"sudo_approval","command":"p","args":["p"]}`
	const nullCommand = `{"type":"sudo_approval","command":null,"args":["p"]}`
	const invalidArgs = `{"type":"sudo_approval","args":[null]}`
	const argsOnly = `{"type":"sudo_approval","args":[]}`
	const check = `{"type":"check_user","args":[]}`
	const session = `{"type":"session_event","args":[]}`
	for _, tc := range []struct {
		name, frame string
		size, split int
		tooLarge    bool
	}{
		{"legacy at limit", legacy, 8192, 0, false},
		{"legacy one byte over with leading whitespace", legacy, 8193, 8192, true},
		{"null command one byte over", nullCommand, 8193, 8192, true},
		{"invalid args one byte over", invalidArgs, 8193, 8192, true},
		{"check_user one byte over", check, 8193, 8192, true},
		{"session_event one byte over", session, 8193, 8192, true},
		{"args only after leading whitespace", argsOnly, 8192 + len(argsOnly), 8192, false},
		{"args only splits at old limit", argsFrame(8193), 8193, 8192, false},
		{"args only at new limit", argsFrame(24576), 24576, 8192, false},
		{"args only one byte over new limit", argsFrame(24577), 24577, 8192, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frame := strings.Repeat(" ", tc.size-len(tc.frame)) + tc.frame
			reader := io.MultiReader(strings.NewReader(frame[:tc.split]), strings.NewReader(frame[tc.split:]))
			got, err := readAuthRequest(reader, func() {})
			if tc.tooLarge {
				assert.ErrorIs(t, err, errAuthFrameTooLarge)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tc.frame, string(got))
		})
	}
}

func TestSplitSyntaxErrorOffset(t *testing.T) {
	padding := strings.Repeat(" ", 8192)
	t.Run("outside legacy limit", func(t *testing.T) {
		_, err := readAuthRequest(strings.NewReader(padding+"!"), func() {})
		assert.ErrorIs(t, err, errAuthFrameTooLarge)
	})
	t.Run("inside legacy limit", func(t *testing.T) {
		_, err := readAuthRequest(strings.NewReader("!"+padding), func() {})
		var syntaxError *json.SyntaxError
		require.ErrorAs(t, err, &syntaxError)
		assert.EqualValues(t, 1, syntaxError.Offset)
	})
	t.Run("at legacy limit", func(t *testing.T) {
		_, err := readAuthRequest(strings.NewReader(padding[1:]+"!"), func() {})
		var syntaxError *json.SyntaxError
		require.ErrorAs(t, err, &syntaxError)
		assert.EqualValues(t, 8192, syntaxError.Offset)
	})
}

func TestLateSudoVerdictKeepsArgumentBoundaries(t *testing.T) {
	const (
		command = `,"command":"p a b"`
		joined  = `,"args":["p","a b"]`
		split   = `,"args":["p","a","b"]`
	)
	for _, tc := range []struct {
		name, oldArgs, newArgs string
		approved               bool
	}{
		{name: "different boundaries", oldArgs: joined, newArgs: split},
		{name: "previous arguments present", oldArgs: joined},
		{name: "current arguments present", newArgs: joined},
		{name: "same arguments", oldArgs: joined, newArgs: joined, approved: true},
		{name: "legacy pair", approved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				am := newHoldTestManager(t, &fakeAlpacon{approvalBody: `{"status":"mfa_required"}`})
				req := holdTestRequest("44", false)
				req.Command = "p a b"
				old, _ := startPAMFrame(t, am, sudoArgsFrame(t, req, command+tc.oldArgs), nil)
				<-old.done
				assert.Contains(t, old.output(t), `"reason":"Response timeout"`)

				current, socket := startPAMFrame(t, am, sudoArgsFrame(t, req, command+tc.newArgs), nil)
				synctest.Wait()
				verdict := serverVerdict(req, true, "")
				err := am.HandleSudoApprovalResponse(verdict)
				if tc.approved {
					require.NoError(t, err)
					assert.Equal(t, marshalResponse(t, verdict), current.output(t))
					return
				}
				assert.Error(t, err)
				assert.Zero(t, socket.writeCount(), "late verdict reached the successor")
				<-current.done
				assert.Contains(t, current.output(t), `"reason":"Response timeout"`)
			})
		})
	}

	t.Run("different boundaries after held wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			am := newHoldTestManager(t, &fakeAlpacon{approvalBody: pendingBody(300)})
			req := holdTestRequest("44", true)
			req.Command = "p a b"
			old, _ := startPAMFrame(t, am, sudoArgsFrame(t, req, command+joined), nil)
			require.Equal(t, wantInterim, old.interim(t))
			require.NoError(t, old.conn.Close())
			<-old.done
			synctest.Wait()

			current, socket := startPAMFrame(t, am, sudoArgsFrame(t, req, command+split), nil)
			require.Equal(t, wantInterim, current.interim(t))
			err := am.HandleSudoApprovalResponse(serverVerdict(req, true, ""))
			assert.ErrorContains(t, err, "ended wait")
			assert.Equal(t, 1, socket.writeCount(), "the successor must only receive its interim frame")
			require.NoError(t, current.conn.Close())
			<-current.done
		})
	})
}

func TestSudoVerdictAllowsDifferentCommandAfterPIDReuse(t *testing.T) {
	for _, tc := range []struct{ name, oldArgs string }{
		{name: "previous arguments present", oldArgs: `,"args":["q"]`},
		{name: "legacy previous request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				am := newHoldTestManager(t, &fakeAlpacon{approvalBody: `{"status":"mfa_required"}`})
				req := holdTestRequest("44", false)
				old, _ := startPAMFrame(t, am, sudoArgsFrame(t, req, `,"command":"q"`+tc.oldArgs), nil)
				<-old.done
				assert.Contains(t, old.output(t), `"reason":"Response timeout"`)

				req.Command = "p a b"
				current, _ := startPAMFrame(t, am, sudoArgsFrame(t, req, `,"command":"p a b","args":["p","a b"]`), nil)
				synctest.Wait()
				verdict := serverVerdict(req, true, "")
				require.NoError(t, am.HandleSudoApprovalResponse(verdict))
				assert.Equal(t, marshalResponse(t, verdict), current.output(t))
			})
		})
	}
}

func TestWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &fakeAlpacon{
			approvalStatuses: []int{http.StatusServiceUnavailable, http.StatusOK},
			approvalAnswer: func(body map[string]any) string {
				return strings.TrimSuffix(pendingBody(300), "}") + `,"approval_nonce":` +
					strconv.Quote(body["approval_nonce"].(string)) + "}"
			},
		}
		am := newHoldTestManager(t, api)
		req := holdTestRequest("44", true)
		req.Command = "p a b"
		first, _ := startPAMFrame(t, am, sudoArgsFrame(t, req, `,"args":["p","a b"]`), nil)
		require.Equal(t, wantInterim, <-first.lines)
		posts := api.postsTo("/sudo-approval/")
		require.Len(t, posts, 2)
		assert.Equal(t, posts[0].raw, posts[1].raw)
		assert.Equal(t, []any{"p", "a b"}, posts[0].body["args"])
		stale := serverVerdict(req, true, "")
		stale.ApprovalNonce = posts[0].body["approval_nonce"].(string)

		duplicate := req
		duplicate.PID, duplicate.RequestID = 45, "45"
		dup, _ := startPAMFrame(t, am, sudoArgsFrame(t, duplicate, `,"args":["p","a b"]`), nil)
		assert.Contains(t, dup.output(t), `"error_code":"`+sudoCodeAlreadyWaiting+`"`)
		require.Len(t, api.postsTo("/sudo-approval/"), 2)

		distinct := req
		distinct.PID, distinct.RequestID = 46, "46"
		separate, _ := startPAMFrame(t, am, sudoArgsFrame(t, distinct, `,"args":["p","a","b"]`), nil)
		synctest.Wait()
		posts = api.postsTo("/sudo-approval/")
		require.Len(t, posts, 3)
		assert.Equal(t, []any{"p", "a", "b"}, posts[2].body["args"])
		require.Equal(t, wantInterim, separate.interim(t))
		require.NoError(t, separate.conn.Close())
		<-separate.done

		require.NoError(t, first.conn.Close())
		<-first.done
		synctest.Wait()
		require.Error(t, am.HandleSudoApprovalResponse(stale))

		req.RunasUser = "other"
		current, _ := startPAMFrame(t, am, sudoArgsFrame(t, req, `,"args":["p","a","b"]`), nil)
		require.Equal(t, wantInterim, current.interim(t))
		posts = api.postsTo("/sudo-approval/")
		require.Len(t, posts, 4)
		assert.Equal(t, []any{"p", "a", "b"}, posts[3].body["args"])
		assert.Equal(t, "other", posts[3].body["runas_user"])
		assert.Error(t, am.HandleSudoApprovalResponse(stale))

		good := serverVerdict(req, true, "")
		good.ApprovalNonce = posts[3].body["approval_nonce"].(string)
		require.NoError(t, am.HandleSudoApprovalResponse(good))
		good.ApprovalNonce = ""
		assert.Equal(t, wantInterim+marshalResponse(t, good), current.output(t))

		waiting, _ := startPAMFrame(t, am, sudoArgsFrame(t, duplicate, `,"args":["p","a b"]`), nil)
		waiting.interim(t)
		stopped := make(chan struct{})
		go func() { am.Stop(); close(stopped) }()
		assert.Contains(t, waiting.output(t), `"error_code":"SUDO_APPROVAL_PENDING"`)
		assert.NotContains(t, waiting.output(t), `"args"`)
		<-stopped
		synctest.Wait()
		ends := api.postsTo("/wait-ended/")
		require.Len(t, ends, 3)
		for _, end := range ends {
			assert.NotContains(t, end.body, "args")
			assert.Equal(t, "p a b", end.body["command"])
		}
	})
}

func TestSameWaitWithMatchingOrMissingArguments(t *testing.T) {
	const (
		text = `,"command":"p a b"`
		args = `,"args":["p","a b"]`
	)
	for _, tc := range []struct {
		name, oldArgs, newArgs string
		wantEnds               int
	}{
		{name: "same arguments", oldArgs: args, newArgs: args},
		{name: "previous request has only text", newArgs: args, wantEnds: 1},
		{name: "new request has only text", oldArgs: args, wantEnds: 1},
		{name: "both requests have only text"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := &fakeAlpacon{approvalBody: pendingBody(300)}
				am := newHoldTestManager(t, api)
				req := holdTestRequest("44", true)
				old, _ := startPAMFrame(t, am, sudoArgsFrame(t, req, text+tc.oldArgs), nil)
				require.Equal(t, wantInterim, old.interim(t))

				duplicate := holdTestRequest("45", true)
				dup, _ := startPAMFrame(t, am, sudoArgsFrame(t, duplicate, text+tc.newArgs), nil)
				assert.Contains(t, dup.output(t), `"error_code":"`+sudoCodeAlreadyWaiting+`"`)
				require.Len(t, api.postsTo("/sudo-approval/"), 1)

				current, _ := startPAMFrame(t, am, sudoArgsFrame(t, req, text+tc.newArgs), nil)
				require.Equal(t, wantInterim, current.interim(t))
				assert.Equal(t, wantInterim, old.output(t))
				assert.Len(t, api.postsTo("/sudo-approval/"), 2)
				assert.Len(t, api.postsTo("/wait-ended/"), tc.wantEnds)
			})
		})
	}
}

func TestWaitEndsAfterPIDReuseWithDifferentArgumentBoundaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &fakeAlpacon{approvalBody: pendingBody(300)}
		am := newHoldTestManager(t, api)
		req := holdTestRequest("44", true)
		req.Command = "p a b"

		old, _ := startPAMFrame(t, am, sudoArgsFrame(t, req, `,"args":["p","a b"]`), nil)
		require.Equal(t, wantInterim, old.interim(t))
		current, socket := startPAMFrame(t, am, sudoArgsFrame(t, req, `,"args":["p","a","b"]`), nil)
		require.Equal(t, wantInterim, current.interim(t))
		assert.Equal(t, wantInterim, old.output(t))
		posts := api.recorded()
		require.Len(t, posts, 3)
		assert.Equal(t, posts[0].path+holdTestRef+"/wait-ended/", posts[1].path)
		assert.Equal(t, posts[0].path, posts[2].path)

		verdict := serverVerdict(req, true, "")
		assert.ErrorContains(t, am.HandleSudoApprovalResponse(verdict), "ended wait")
		assert.Equal(t, 1, socket.writeCount(), "late verdict reached the successor")

		verdict.ApprovalNonce = posts[2].body["approval_nonce"].(string)
		require.NoError(t, am.HandleSudoApprovalResponse(verdict))
		verdict.ApprovalNonce = ""
		assert.Equal(t, wantInterim+marshalResponse(t, verdict), current.output(t))
		assert.Len(t, api.postsTo("/wait-ended/"), 1)
	})
}

func TestRelayDoesNotLogArgumentsOrDecodeErrors(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&logs).Level(zerolog.DebugLevel)
	t.Cleanup(func() { log.Logger = previous })

	synctest.Test(t, func(t *testing.T) {
		const synthetic = "synthetic-argument-secret"
		api := &fakeAlpacon{approvalBody: "{}"}
		am := newHoldTestManager(t, api)
		req := holdTestRequest("44", false)
		fields := `,"args":["p","` + synthetic + `"]`
		pc, _ := startPAMFrame(t, am, sudoArgsFrame(t, req, fields), nil)
		synctest.Wait()
		posts := api.recorded()
		require.Len(t, posts, 1)
		assert.Equal(t, []any{"p", synthetic}, posts[0].body["args"])
		verdict := serverVerdict(req, true, "")
		verdict.Command = "p"
		require.NoError(t, am.HandleSudoApprovalResponse(verdict))
		reply := pc.output(t)
		assert.NotContains(t, reply, synthetic)
		assert.NotContains(t, reply, `"args"`)

		for _, fields := range []string{
			`,"args":["` + synthetic + `",!]`,
			`,"args":["` + synthetic + `",null]`,
		} {
			bad, _ := startPAMFrame(t, am, sudoArgsFrame(t, req, fields), nil)
			<-bad.done
			reply := bad.output(t)
			assertAuthDenial(t, []byte(reply))
			assert.NotContains(t, reply, synthetic)
			assert.NotContains(t, reply, "invalid character")
		}
		require.Len(t, api.recorded(), 1)

		const commandSecret = "synthetic-command-secret"
		const command = "p " + commandSecret
		const discarded = "synthetic-discarded-argument"
		mismatch := holdTestRequest("45", false)
		mismatchFields := `,"command":"` + command + `","args":["p","` + discarded + `"]`
		pc, _ = startPAMFrame(t, am, sudoArgsFrame(t, mismatch, mismatchFields), nil)
		synctest.Wait()
		posts = api.recorded()
		require.Len(t, posts, 2)
		assert.Equal(t, command, posts[1].body["command"])
		assert.NotContains(t, posts[1].body, "args")
		verdict = serverVerdict(mismatch, true, "")
		verdict.Command = "p"
		require.NoError(t, am.HandleSudoApprovalResponse(verdict))
		reply = pc.output(t)
		assert.NotContains(t, reply, discarded)
		assert.NotContains(t, reply, `"args"`)

		assert.Contains(t, logs.String(), `{"level":"debug","message":"Dropped sudo args because they disagree with the command"}`+"\n")
		assert.NotContains(t, logs.String(), commandSecret)
		assert.NotContains(t, logs.String(), discarded)
		assert.NotContains(t, logs.String(), synthetic)
		assert.NotContains(t, logs.String(), "invalid character")
	})
}

func sudoArgsFrame(t *testing.T, req SudoApprovalRequest, fields string) []byte {
	t.Helper()
	data, err := json.Marshal(req)
	require.NoError(t, err)
	var envelope map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &envelope))
	delete(envelope, "command")
	data, err = json.Marshal(envelope)
	require.NoError(t, err)
	return append(data[:len(data)-1], fields+"}"...)
}
