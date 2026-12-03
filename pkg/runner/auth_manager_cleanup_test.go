package runner

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// registerPipeRequest registers a pending request the way handleSudoApprovalRequest
// does; registeredRequest returns the instance it registered.
func registerPipeRequest(am *AuthManager, req SudoApprovalRequest) net.Conn {
	client, server := net.Pipe()
	am.pidToSessionMap[req.PID] = &SessionInfo{
		Kind:      TrackerKindWebsh,
		SessionID: req.SessionID,
		PID:       req.PID,
		Requests: map[string]*SudoRequest{
			req.RequestID: newSudoRequest(server, req),
		},
	}
	return client
}

// registeredRequest returns the instance registered under requestID, or nil.
func registeredRequest(am *AuthManager, requestID string) *SudoRequest {
	am.mu.RLock()
	defer am.mu.RUnlock()
	return am.findRequestLocked(requestID)
}

// registerCompletionChannel returns the completion channel of the request
// registered under requestID: the one its waiter parks on.
func registerCompletionChannel(am *AuthManager, requestID string) chan struct{} {
	return registeredRequest(am, requestID).done
}

// expectSingleResponse decodes the one response the connection is allowed to
// carry and asserts the write was followed by a close.
func expectSingleResponse(t *testing.T, client net.Conn) SudoApprovalResponse {
	t.Helper()

	// Without this a regression hangs until the suite-wide panic instead of failing here.
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))

	dec := json.NewDecoder(client)
	var resp SudoApprovalResponse
	require.NoError(t, dec.Decode(&resp), "decoding response")

	// EOF proves both: no second response, and the connection was closed.
	assert.ErrorIs(t, dec.Decode(&resp), io.EOF, "expected EOF after single response")
	return resp
}

// TestFinalizeRequest_SendsSingleFullResponseAndCloses pins the one-response rule:
// the PAM client parses all it reads until EOF as one JSON document (alpamon-pam
// alpacon_approval.c), so a second response would break it.
func TestFinalizeRequest_SendsSingleFullResponseAndCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		req := SudoApprovalRequest{
			RequestID: "req-1",
			Username:  "alice",
			Groupname: "wheel",
			PID:       4242,
			PPID:      4200,
			Command:   "sudo systemctl restart nginx",
			SessionID: "sess-1",
		}
		client := registerPipeRequest(am, req)

		// net.Pipe is unbuffered, so the write has to run against this goroutine's reads.
		go am.finalizeRequest(registeredRequest(am, req.RequestID), "Communication error")

		want := SudoApprovalResponse{
			RequestID: "req-1",
			Type:      "sudo_approval_response",
			Username:  "alice",
			Groupname: "wheel",
			PID:       4242,
			PPID:      4200,
			Command:   "sudo systemctl restart nginx",
			SessionID: "sess-1",
			Reason:    "Communication error",
		}
		assert.Equal(t, want, expectSingleResponse(t, client))

		// finalizeRequest deregisters before it writes, so the close above means the deletion already happened.
		assert.NotContains(t, am.pidToSessionMap[4242].Requests, "req-1", "request was not deregistered")
	})
}

// TestFinalizeRequest_UnknownRequestIsNoop covers a request HandleSudoApprovalResponse
// already took: finalizing it must leave every other pending request alone.
func TestFinalizeRequest_UnknownRequestIsNoop(t *testing.T) {
	am := newTestAuthManager()
	pending := SudoApprovalRequest{RequestID: "req-pending", PID: 2, SessionID: "sess-2"}
	registerPipeRequest(am, pending)

	am.finalizeRequest(newSudoRequest(nil, SudoApprovalRequest{RequestID: "req-gone"}), "Response timeout")

	assert.Contains(t, am.pidToSessionMap[2].Requests, "req-pending", "an unrelated pending request was dropped")
}

// TestFinalizeRequest_RacesHandleResponse is the race the single-ownership rule
// exists for: a server response arriving at the same moment the request gives up.
// Both paths delete under am.mu, so only the winner finds the request and writes.
func TestFinalizeRequest_RacesHandleResponse(t *testing.T) {
	am := newTestAuthManager()
	req := SudoApprovalRequest{RequestID: "req-race", Username: "alice", PID: 3333, SessionID: "sess-race"}
	client := registerPipeRequest(am, req)
	registered := registeredRequest(am, req.RequestID)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		am.finalizeRequest(registered, "Response timeout")
	}()
	go func() {
		defer wg.Done()
		_ = am.HandleSudoApprovalResponse(SudoApprovalResponse{
			RequestID: req.RequestID,
			Type:      "sudo_approval_response",
			Approved:  true,
			Username:  "alice",
			PID:       3333,
			SessionID: "sess-race",
		})
	}()

	resp := expectSingleResponse(t, client)
	assert.Equal(t, req.RequestID, resp.RequestID)
	// Exactly one of the two wrote, so the response is wholly one path's or
	// wholly the other's—never a mix.
	approval := resp.Approved && resp.Reason == ""
	timeout := !resp.Approved && resp.Reason == "Response timeout"
	assert.Truef(t, approval || timeout, "response belongs to neither path: %+v", resp)

	wg.Wait()
}

// TestRemovePIDSessionMapping_DeniesPendingRequestsAndSignalsWaiter checks both
// halves of the remover's job for requests it puts out of finalizeRequest's reach:
// answering and closing them, or the PAM client waits out its own timeout and falls
// back to its fail-open setting, and signalling handleSudoApprovalRequest, which is
// still parked on the completion channel holding an already-answered request.
func TestRemovePIDSessionMapping_DeniesPendingRequestsAndSignalsWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		req := SudoApprovalRequest{
			RequestID: "req-websh",
			Username:  "alice",
			PID:       7777,
			Command:   "sudo reboot",
			SessionID: "sess-websh",
		}
		client := registerPipeRequest(am, req)
		completion := registerCompletionChannel(am, req.RequestID)

		go am.RemovePIDSessionMapping(7777)

		want := SudoApprovalResponse{
			RequestID: "req-websh",
			Type:      "sudo_approval_response",
			Username:  "alice",
			PID:       7777,
			Command:   "sudo reboot",
			SessionID: "sess-websh",
			Reason:    "Session ended",
		}
		assert.Equal(t, want, expectSingleResponse(t, client))

		// No wall-clock guard: a waiter that is never signalled makes this receive unsatisfiable, and the bubble says so.
		<-completion
	})
}

// TestHandleSudoApprovalResponse_SignalsWaiterOnWriteFailure covers a client that
// gave up before the server answered: the write fails, but the request is already
// deregistered, so nothing else will ever release the waiter.
func TestHandleSudoApprovalResponse_SignalsWaiterOnWriteFailure(t *testing.T) {
	am := newTestAuthManager()
	req := SudoApprovalRequest{RequestID: "req-dead", Username: "alice", PID: 9999, SessionID: "sess-dead"}
	client := registerPipeRequest(am, req)
	completion := registerCompletionChannel(am, req.RequestID)
	_ = client.Close()

	err := am.HandleSudoApprovalResponse(SudoApprovalResponse{
		RequestID: req.RequestID,
		Type:      "sudo_approval_response",
		Approved:  true,
		Username:  "alice",
		PID:       9999,
		SessionID: "sess-dead",
	})
	assert.Error(t, err, "a write to a closed client should be reported")

	select {
	case <-completion:
	default:
		assert.Fail(t, "waiter was never signaled")
	}
}

// TestAddPIDSessionMapping_SameEntryKeepsRequests checks re-registering the entry
// already installed for a pid displaces nothing. The connection is closed up front:
// a regression that denied them would fail its write instead of blocking on net.Pipe.
func TestAddPIDSessionMapping_SameEntryKeepsRequests(t *testing.T) {
	am := newTestAuthManager()
	req := SudoApprovalRequest{RequestID: "req-same", Username: "alice", PID: 1212, SessionID: "sess-same"}
	client := registerPipeRequest(am, req)
	_ = client.Close()
	session := am.pidToSessionMap[1212]

	am.AddPIDSessionMapping(1212, session)

	assert.Contains(t, session.Requests, req.RequestID, "re-registering the same entry dropped its pending request")
}

// TestAddPIDSessionMapping_DeniesReplacedRequests covers a pid reused by a new
// session: overwriting puts the old entry's requests out of reach just as removing
// it does, so the replacement has to answer them too.
func TestAddPIDSessionMapping_DeniesReplacedRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		req := SudoApprovalRequest{RequestID: "req-stale", Username: "alice", PID: 5555, SessionID: "sess-old"}
		client := registerPipeRequest(am, req)

		go am.AddPIDSessionMapping(5555, &SessionInfo{
			SessionID: "sess-new",
			PID:       5555,
			Requests:  map[string]*SudoRequest{},
		})

		want := SudoApprovalResponse{
			RequestID: "req-stale",
			Type:      "sudo_approval_response",
			Username:  "alice",
			PID:       5555,
			SessionID: "sess-old",
			Reason:    "Session replaced",
		}
		assert.Equal(t, want, expectSingleResponse(t, client))
	})
}

func TestAddPIDCommandMapping_DeniesReplacedRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		req := SudoApprovalRequest{RequestID: "req-stale-cmd", Username: "bob", PID: 6666}
		client := registerPipeRequest(am, req)

		go am.AddPIDCommandMapping(6666, "cmd-new", "bob")

		want := SudoApprovalResponse{
			RequestID: "req-stale-cmd",
			Type:      "sudo_approval_response",
			Username:  "bob",
			PID:       6666,
			Reason:    "Session replaced",
		}
		assert.Equal(t, want, expectSingleResponse(t, client))
	})
}

// TestHandleSudoApprovalRequest_RetryFailureAnswersOnce is issue #396 itself: the
// retry-failure path used to write its own response and close, then leave the
// still-registered request for a second response and close. The cancelled context
// fails the retry immediately instead of spending its 25s budget.
func TestHandleSudoApprovalRequest_RetryFailureAnswersOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		am.ctx = ctx
		am.pidToSessionMap[4200] = &SessionInfo{
			Kind:      TrackerKindWebsh,
			SessionID: "sess-retry",
			PID:       4200,
			Requests:  make(map[string]*SudoRequest),
		}
		data, err := json.Marshal(SudoApprovalRequest{
			RequestID: "424242",
			Type:      "sudo_approval",
			Username:  "alice",
			PID:       424242,
			PPID:      4200,
			Command:   "sudo reboot",
		})
		require.NoError(t, err)
		client, server := net.Pipe()

		go am.handleBoundSudoApprovalRequest(t.Context(), data, server, sudoPeerBinding{}, sudoIdentityFor)

		want := SudoApprovalResponse{
			RequestID:    "424242",
			Type:         "sudo_approval_response",
			Username:     "alice",
			PID:          424242,
			PPID:         4200,
			Command:      "sudo reboot",
			IsAlpconUser: true,
			SessionID:    "sess-retry",
			Reason:       "Communication error",
		}
		assert.Equal(t, want, expectSingleResponse(t, client))
		assert.NotContains(t, am.pidToSessionMap[4200].Requests, "424242", "request was not deregistered")
	})
}

// TestHandleSudoApprovalRequest_LocalSudoRegistersNothing checks a sudo outside any
// tracked session is answered on the spot and registers nothing.
func TestHandleSudoApprovalRequest_LocalSudoRegistersNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		data, err := json.Marshal(SudoApprovalRequest{
			RequestID: "999999",
			Type:      "sudo_approval",
			Username:  "alice",
			PID:       999999,
		})
		require.NoError(t, err)
		client, server := net.Pipe()

		go am.handleSudoRequest(server) // Driven through the owner, since that is what closes now.
		_, err = client.Write(data)
		require.NoError(t, err)

		resp := expectSingleResponse(t, client)
		assert.Truef(t, resp.Approved, "local sudo must be approved: %+v", resp)
		assert.Falsef(t, resp.IsAlpconUser, "local sudo is not an Alpacon user: %+v", resp)
		assert.Empty(t, am.pidToSessionMap, "tracker entries left behind")
	})
}

func TestRemovePIDCommandMapping_DeniesPendingRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		req := SudoApprovalRequest{RequestID: "req-cmd", Username: "bob", PID: 8888}
		client := registerPipeRequest(am, req)
		session := am.pidToSessionMap[8888]
		session.Kind = TrackerKindCommand
		session.SessionID = ""
		session.CommandID = "cmd-1"

		go am.RemovePIDCommandMapping(8888, "cmd-1")

		want := SudoApprovalResponse{
			RequestID: "req-cmd",
			Type:      "sudo_approval_response",
			Username:  "bob",
			PID:       8888,
			Reason:    "Session ended",
		}
		assert.Equal(t, want, expectSingleResponse(t, client))
	})
}

type closeTrackingConn struct {
	net.Conn
	mu     sync.Mutex
	closed bool
}

func (c *closeTrackingConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.Conn.Close()
}

func (c *closeTrackingConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func TestHandleSudoRequest_ClosesConnectionWhenReadFails(t *testing.T) {
	am := newTestAuthManager()
	client, server := net.Pipe()
	conn := &closeTrackingConn{Conn: server}
	require.NoError(t, client.Close()) // Makes the handler's first Read fail.

	am.handleSudoRequest(conn)

	assert.True(t, conn.isClosed(), "connection was left open after the read failed")
}

func TestReadAuthRequestAcrossReadsAtSizeLimit(t *testing.T) {
	prefix := `{"type":"check_user","username":"`
	suffix := `"}`
	username := strings.Repeat("a", authSocketReadBufferSize-len(prefix)-len(suffix))
	frame, err := readAuthRequest(io.MultiReader(strings.NewReader(prefix), strings.NewReader(username), strings.NewReader(suffix)))
	require.NoError(t, err)
	assert.Equal(t, prefix+username+suffix, string(frame))
}

func assertAuthDenial(t *testing.T, data []byte) {
	t.Helper()
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &fields))
	assert.NotContains(t, fields, "is_alpacon_user")
	assert.Len(t, fields, 3)
	var response struct {
		Type     string
		Approved *bool
		Reason   string
	}
	require.NoError(t, json.Unmarshal(data, &response))
	assert.Equal(t, "sudo_approval_response", response.Type)
	require.NotNil(t, response.Approved)
	assert.False(t, *response.Approved)
	assert.NotEmpty(t, response.Reason)
}

func TestHandleSudoRequest_ClosesConnectionOnEveryPath(t *testing.T) {
	// Every payload here leaves handleSudoRequest by a different return, and each
	// of those returns gave up its own Close call to the deferred one.
	tests := []struct {
		name         string
		payload      string
		wantResponse bool
	}{
		{name: "malformed JSON", payload: `{"type":]}`},
		{name: "missing type", payload: `{"username":"alice"}`},
		{name: "oversized", payload: strings.Repeat(" ", authSocketReadBufferSize) + "{"},
		{name: "unknown type", payload: `{"type":"nope"}`},
		{name: "check_user with a malformed body", payload: `{"type":"check_user","ppid":"not-an-int"}`},
		{name: "check_user with no session", payload: `{"type":"check_user","username":"alice","pid":4242,"ppid":1}`, wantResponse: true},
		{name: "sudo_approval with a malformed body", payload: `{"type":"sudo_approval","ppid":"not-an-int"}`, wantResponse: true},
		{name: "session_event with no username", payload: `{"type":"session_event","service":"sshd","pid":4242}`, wantResponse: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			am := newTestAuthManager()
			client, server := net.Pipe()
			conn := &closeTrackingConn{Conn: server}

			done := make(chan struct{})
			go func() {
				am.handleSudoRequest(conn)
				close(done)
			}()

			_, err := client.Write([]byte(tt.payload))
			require.NoError(t, err)

			// Without this a regression hangs until the suite-wide panic instead of failing here.
			_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
			data, err := io.ReadAll(client)
			require.NoError(t, err, "the PAM side never saw EOF, so the handler left the connection open")
			if tt.wantResponse {
				assert.NotEmpty(t, data, "the handler closed without answering, so PAM has to time out instead of failing open")
			} else {
				assertAuthDenial(t, data)
				if tt.name == "oversized" {
					assert.Contains(t, string(data), "too large")
				}
			}

			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("handleSudoRequest did not return")
			}
			assert.True(t, conn.isClosed(), "connection was left open")
			_ = client.Close()
		})
	}
}

// readErrConn fails every Read while leaving Write to the real connection, so a
// test can watch what the handler answers on the read-failure path.
type readErrConn struct{ *closeTrackingConn }

func (readErrConn) Read(p []byte) (int, error) { return copy(p, `{"type":`), errors.New("read failed") }

type panicOnReadConn struct{ *closeTrackingConn }

func (panicOnReadConn) Read([]byte) (int, error) { panic("read exploded") }

func TestHandleSudoRequest_AnswersBeforeClosingWhenReadFails(t *testing.T) {
	am := newTestAuthManager()
	client, server := net.Pipe()
	conn := readErrConn{&closeTrackingConn{Conn: server}}

	done := make(chan struct{})
	go func() {
		am.handleSudoRequest(conn)
		close(done)
	}()

	// Without this a regression hangs until the suite-wide panic instead of failing here.
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	data, err := io.ReadAll(client)
	require.NoError(t, err, "the PAM side never saw EOF, so the handler left the connection open")

	assertAuthDenial(t, data)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleSudoRequest did not return")
	}
	assert.True(t, conn.isClosed(), "connection was left open after the read failed")
	_ = client.Close()
}

func TestHandleSudoRequest_DeniesOnReadPanic(t *testing.T) {
	am := newTestAuthManager()
	client, server := net.Pipe()
	conn := panicOnReadConn{&closeTrackingConn{Conn: server}}

	done := make(chan struct{})
	go func() { defer close(done); am.handleSudoRequest(conn) }()
	data, err := io.ReadAll(client)
	require.NoError(t, err)
	assertAuthDenial(t, data)
	<-done
	assert.True(t, conn.isClosed(), "a panicking handler left the descriptor open")
	_ = client.Close()
}

func TestHandleSudoRequest_DeniesBeforeFirstWriteOnHandlerPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		am := newTestAuthManager()
		client, server := net.Pipe()
		defer func() { _ = client.Close() }()
		called := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			am.handleSudoRequestWithIdentity(server, func(int, int, sudoPeerBinding) sudoIdentity {
				close(called)
				panic("identity lookup failed")
			})
		}()
		_, err := io.WriteString(client, `{"type":"check_user","pid":42}`)
		require.NoError(t, err)
		data, err := io.ReadAll(client)
		require.NoError(t, err)
		assertAuthDenial(t, data)
		<-done
		<-called
	})
}

// blockingWriteConn parks the first Write until release is closed, holding a
// response in flight while the test drives the waiter out.
type blockingWriteConn struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *blockingWriteConn) Write(b []byte) (int, error) {
	c.once.Do(func() {
		close(c.entered)
		<-c.release
	})
	return c.Conn.Write(b)
}

type readResult struct {
	resp SudoApprovalResponse
	err  error
}

// readResponseAsync decodes the one response the connection carries, on its own
// goroutine: a handover test has to keep reading while it drives the waiter out,
// and net.Pipe gives the taker's write nowhere to land otherwise.
func readResponseAsync(client net.Conn) <-chan readResult {
	results := make(chan readResult, 1)
	go func() {
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		var resp SudoApprovalResponse
		err := json.NewDecoder(client).Decode(&resp)
		results <- readResult{resp: resp, err: err}
	}()

	return results
}

// TestHandleSudoApprovalRequest_ShutdownWaitsForTakenResponse pins the handover the
// deferred close depends on. HandleSudoApprovalResponse deregisters the request
// before it writes, so a shutdown landing in that window finds nothing pending and
// the waiter must still not close on a response already going out.
func TestHandleSudoApprovalRequest_ShutdownWaitsForTakenResponse(t *testing.T) {
	// Registration happens before the post, so a served request is one that can be taken.
	registered := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(registered)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	am := newTestAuthManager()
	ctx, cancel := context.WithCancel(context.Background())
	am.ctx = ctx
	am.session = &scheduler.Session{BaseURL: srv.URL, Client: http.DefaultClient}
	am.pidToSessionMap[4200] = &SessionInfo{
		Kind:      TrackerKindWebsh,
		SessionID: "sess-shutdown",
		PID:       4200,
		Requests:  make(map[string]*SudoRequest),
	}

	data, err := json.Marshal(SudoApprovalRequest{
		RequestID: "424242",
		Type:      "sudo_approval",
		Username:  "alice",
		PID:       424242,
		PPID:      4200,
		Command:   "sudo reboot",
	})
	require.NoError(t, err)

	client, server := net.Pipe()
	tracked := &closeTrackingConn{Conn: server}
	conn := &blockingWriteConn{
		Conn:    tracked,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	go am.handleSudoRequest(conn)
	_, err = client.Write(data)
	require.NoError(t, err)

	results := readResponseAsync(client)

	select {
	case <-registered:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached the server")
	}

	go func() {
		_ = am.HandleSudoApprovalResponse(SudoApprovalResponse{
			RequestID: "424242",
			Type:      "sudo_approval_response",
			Username:  "alice",
			SessionID: "sess-shutdown",
			Approved:  true,
		})
	}()

	select {
	case <-conn.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the response write never started")
	}

	cancel()
	// A cheap check that fails on this line rather than on the decode below. It can
	// still pass without entering the window—a waiter that has not reached its close
	// yet looks the same as one correctly parked—so neither tightening nor lengthening
	// this sleep strengthens the test. What carries it is the decode at the end: the
	// response arriving whole is the property, and that assertion is unconditional.
	time.Sleep(100 * time.Millisecond)
	assert.False(t, tracked.isClosed(), "the waiter closed a connection whose response was still going out")
	close(conn.release)

	got := <-results
	require.NoError(t, got.err, "the approved response never reached the PAM client")
	assert.True(t, got.resp.Approved, "response: got %+v", got.resp)
}

// TestDenyPendingRequests_StalledPeerDoesNotDelayTheRest pins what
// authSocketHandoverTimeout claims: a waiter's handover bound has to outlive one
// bounded write, not a whole batch of them. A peer that stopped reading holds up
// its own request only, so the next request's waiter is released well inside its
// bound instead of returning and closing a connection the deny loop has yet to
// reach.
func TestDenyPendingRequests_StalledPeerDoesNotDelayTheRest(t *testing.T) {
	am := newTestAuthManager()

	stalledClient, stalledServer := net.Pipe()
	defer func() { _ = stalledClient.Close() }()
	stalled := &blockingWriteConn{
		Conn:    stalledServer,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}

	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	go func() { _, _ = io.Copy(io.Discard, client) }()

	pending := []*SudoRequest{
		newSudoRequest(stalled, SudoApprovalRequest{RequestID: "req-stalled", Username: "alice"}),
		newSudoRequest(server, SudoApprovalRequest{RequestID: "req-next", Username: "bob"}),
	}
	stalledDone, nextDone := pending[0].done, pending[1].done
	go am.denyPendingRequests(pending, "Session ended")

	select {
	case <-stalled.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the stalled request's write never started")
	}

	select {
	case <-nextDone:
	case <-time.After(2 * time.Second):
		t.Fatal("the second request's waiter was held behind the stalled peer's write")
	}

	// Let the stalled write through so the batch finishes on its own rather than on
	// the write deadline.
	go func() { _, _ = io.Copy(io.Discard, stalledClient) }()
	close(stalled.release)

	select {
	case <-stalledDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the stalled request never signaled once its write went through")
	}
}

// panicOnWriteConn blows up where a denied response is written, the one place in
// denyPendingRequests' goroutine that touches a peer it does not control.
type panicOnWriteConn struct{ net.Conn }

func (panicOnWriteConn) Write([]byte) (int, error) { panic("write exploded") }

// TestDenyPendingRequests_SignalsWhenAnsweringPanics pins the ordering the
// goroutine's recover would otherwise break: the recover keeps a panicking write
// from taking the agent down, but a signal placed after the work is skipped along
// with it, and the waiter then parks the full authSocketHandoverTimeout before
// closing. Failing open after six seconds is worse than failing open at once, so
// the bound this asserts within is deliberately well short of it.
func TestDenyPendingRequests_SignalsWhenAnsweringPanics(t *testing.T) {
	am := newTestAuthManager()

	client, server := net.Pipe()
	defer func() { _ = client.Close() }()

	pending := []*SudoRequest{
		newSudoRequest(panicOnWriteConn{server}, SudoApprovalRequest{RequestID: "req-panic", Username: "alice"}),
	}
	done := pending[0].done

	returned := make(chan struct{})
	go func() {
		am.denyPendingRequests(pending, "Session ended")
		close(returned)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a panicking write left the waiter unsignaled, so it holds the connection until its handover bound expires")
	}

	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("denyPendingRequests never returned after the panic")
	}
}

// TestHandleSudoApprovalRequest_RetryFailureWaitsForTakenResponse covers the
// widest of the three finalizeRequest call sites: a session teardown can take the
// request across the whole retry span, so the retry-failure path reaches its
// finalize with nothing left to take and must still not close on the teardown's
// in-flight write.
func TestHandleSudoApprovalRequest_RetryFailureWaitsForTakenResponse(t *testing.T) {
	// 5xx keeps the waiter inside its retry span, where the teardown can take the
	// request out from under it.
	var once sync.Once
	posted := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		once.Do(func() { close(posted) })
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	am := newTestAuthManager()
	ctx, cancel := context.WithCancel(context.Background())
	am.ctx = ctx
	am.session = &scheduler.Session{BaseURL: srv.URL, Client: http.DefaultClient}
	am.pidToSessionMap[4200] = &SessionInfo{
		Kind:      TrackerKindWebsh,
		SessionID: "sess-retry-taken",
		PID:       4200,
		Requests:  make(map[string]*SudoRequest),
	}

	data, err := json.Marshal(SudoApprovalRequest{
		RequestID: "424242",
		Type:      "sudo_approval",
		Username:  "alice",
		PID:       424242,
		PPID:      4200,
		Command:   "sudo reboot",
	})
	require.NoError(t, err)

	client, server := net.Pipe()
	tracked := &closeTrackingConn{Conn: server}
	conn := &blockingWriteConn{
		Conn:    tracked,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	go am.handleSudoRequest(conn)
	_, err = client.Write(data)
	require.NoError(t, err)

	results := readResponseAsync(client)

	select {
	case <-posted:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached the server, so it was never registered")
	}

	go am.RemovePIDSessionMapping(4200)

	select {
	case <-conn.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the teardown's response write never started")
	}

	cancel() // Ends the retry span, so the waiter reaches its finalize.

	// A cheap check that fails on this line rather than on the decode below. It can
	// pass without entering the window—a waiter that has not reached its close yet
	// looks the same. What carries this test is the decode: the response arriving
	// whole is the property, and that assertion is unconditional.
	time.Sleep(100 * time.Millisecond)
	assert.False(t, tracked.isClosed(), "the waiter closed a connection whose response was still going out")
	close(conn.release)

	got := <-results
	require.NoError(t, got.err, "the teardown's response never reached the PAM client")
	assert.Equal(t, "Session ended", got.resp.Reason, "response: %+v", got.resp)
}

func TestIncompleteAuthRequestAtLimitReceivesDenial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = client.Close() }()
		go newTestAuthManager().handleSudoRequest(server)
		require.NoError(t, client.SetDeadline(time.Now().Add(3*time.Second)))
		_, err := io.WriteString(client, "{"+strings.Repeat(" ", authSocketReadBufferSize-1))
		require.NoError(t, err)
		data, err := io.ReadAll(client)
		require.NoError(t, err)
		assertAuthDenial(t, data)
	})
}

type authRequestReaderConn struct {
	net.Conn
	reader io.Reader
}

func (c *authRequestReaderConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

func TestCheckUserEndsAtFirstObject(t *testing.T) {
	const frame = `{"type":"check_user","pid":42,"username":"alice"}`
	for _, r := range []io.Reader{strings.NewReader(frame + "}"), io.MultiReader(strings.NewReader(frame), strings.NewReader("}"))} {
		client, server := net.Pipe()
		done := make(chan struct{})
		processed := 0
		go func() {
			defer close(done)
			newTestAuthManager().handleSudoRequestWithIdentity(&authRequestReaderConn{server, r}, func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
				processed++
				return sudoIdentity{parent: parent}
			})
		}()
		data, err := io.ReadAll(client)
		require.NoError(t, err)
		require.NoError(t, client.Close())
		<-done
		var reply IsAlpconResponse
		require.NoError(t, json.Unmarshal(data, &reply))
		assert.Equal(t, "is_alpacon_response", reply.Type)
		assert.Equal(t, "alice", reply.Username)
		assert.Equal(t, 1, processed)
	}
}

type panicTestReplyConn struct {
	net.Conn
	panicAfterPrefix bool
	writes           int
}

func (c *panicTestReplyConn) Write(b []byte) (int, error) {
	c.writes++
	if c.panicAfterPrefix && c.writes == 1 {
		_, _ = c.Conn.Write(b[:1])
		panic("partial reply")
	}
	return c.Conn.Write(b)
}

func TestHandlerPanicAfterWriteDoesNotAppendDenial(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	conn := &panicTestReplyConn{Conn: server, panicAfterPrefix: true}
	done := make(chan struct{})
	go func() {
		defer close(done)
		newTestAuthManager().handleSudoRequestWithIdentity(conn, func(int, int, sudoPeerBinding) sudoIdentity { return sudoIdentity{} })
	}()
	_, err := io.WriteString(client, `{"type":"check_user","pid":42}`)
	require.NoError(t, err)
	data, err := io.ReadAll(client)
	require.NoError(t, err)
	<-done
	assert.Equal(t, "{", string(data))
	assert.Equal(t, 1, conn.writes)
}

func TestHandlerPanicAfterHandoffLeavesCloseOnlyWriterAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := &fakeAlpacon{}
		am := newHoldTestManager(t, api)
		api.onApproval = func() {
			am.mu.Lock()
			am.displaceRequestLocked("44")
			am.mu.Unlock()
			panic("post interrupted")
		}
		client, server := net.Pipe()
		defer func() { _ = client.Close() }()
		conn := &panicTestReplyConn{Conn: server}
		done := make(chan struct{})
		go func() {
			defer close(done)
			am.handleSudoRequestWithIdentity(conn, func(pid, parent int, _ sudoPeerBinding) sudoIdentity { return sudoIdentity{parent: parent} })
		}()
		data, err := json.Marshal(holdTestRequest("44", false))
		require.NoError(t, err)
		_, err = client.Write(data)
		require.NoError(t, err)
		reply, err := io.ReadAll(client)
		require.NoError(t, err)
		<-done
		assert.Empty(t, reply)
		assert.Zero(t, conn.writes)
	})
}
