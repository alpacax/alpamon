package primary

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testWorkspace = "13572468-9abc-def0-1234-001122334455"
	testServer    = "d217ae32-a82a-4327-9265-d43cef2efef0"
	testTarget    = "0f3f0e5e-7a3b-4c79-9a43-0d1c2b7e5a10"
	testKey       = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	testBearer    = `id="` + testServer + `", key="` + testKey + `"`
)

// testRefusal is an answer given before the upgrade, or a close right after it.
type testRefusal struct {
	status     int
	code       string
	retryAfter string
	seconds    int // sent in the body
	closeCode  int
	closeText  string
}

func (f testRefusal) write(w http.ResponseWriter) {
	if f.retryAfter != "" {
		w.Header().Set("Retry-After", f.retryAfter)
	}
	body := map[string]any{"code": f.code}
	if f.seconds != 0 {
		body["retry_after_seconds"] = f.seconds
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(f.status)
	_ = json.NewEncoder(w).Encode(body)
}

// testAlpacon checks every proof as the server does, admits one connection at a
// time, and probes both when a second one arrives.
type testAlpacon struct {
	t   *testing.T
	url string

	mu         sync.Mutex
	salt       []byte
	challenges map[string]testChallenge
	owner      string // the only key it admits
	grant      time.Duration
	// patience is for an answer, which saves a key first. A test that expects silence
	// shortens it.
	patience time.Duration
	primary  *testSocket
	// halfOpen keeps a primary that went away until a probe finds it silent.
	halfOpen         bool
	challengeRefusal *testRefusal // answers every connect challenge
	// refuse can answer a connection attempt with key before anything else does.
	refuse func(key string) *testRefusal
	// skipRenewal leaves renewals without an answer.
	skipRenewal bool
	// claims maps a claim key to its state.
	claims     map[string]*testClaim
	doubles    int
	connects   []string // the key of each attempt
	statusPath []string
	vectors    map[string]bool
}

type testChallenge struct {
	purpose, clientNonce, key, nonce string
}

type testClaim struct {
	id, state, target string
	secrets           []string
	loseReply         bool
	conflict          bool
	noCode            bool
	digest            string        // of the published code
	refusals          []testRefusal // answered before the state, a zero one with it
}

type testSocket struct {
	conn       *websocket.Conn
	mu         sync.Mutex
	connection string
	secret     string
	replies    chan map[string]any
	gone       chan struct{}
}

func (s *testSocket) send(query string, data map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.conn.WriteJSON(map[string]any{"query": query, "data": data})
}

func newTestAlpacon(t *testing.T, owner string) *testAlpacon {
	t.Helper()
	s := &testAlpacon{
		t: t, salt: make([]byte, 32), challenges: map[string]testChallenge{}, owner: owner,
		grant: 45 * time.Second, patience: time.Minute, claims: map[string]*testClaim{}, vectors: map[string]bool{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+challengePath, s.serveChallenge)
	mux.HandleFunc("POST "+claimsPath+"status/{$}", s.serveClaim)
	mux.HandleFunc("POST "+claimsPath+"{claim}/{action}/{$}", s.serveClaim)
	mux.HandleFunc("GET "+connectPath, s.serveConnect)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	s.url = server.URL
	return s
}

func random32(encoding *base64.Encoding) string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	return encoding.EncodeToString(raw)
}

func refuseJSON(w http.ResponseWriter, status int, code string) {
	testRefusal{status: status, code: code}.write(w)
}

func (s *testAlpacon) serveChallenge(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Purpose     string `json:"purpose"`
		ClientNonce string `json:"client_nonce"`
	}
	assert.NoError(s.t, json.NewDecoder(r.Body).Decode(&body))
	key := r.Header.Get(agentlease.KeyHeader)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch body.Purpose {
	case "connect":
		// The server refuses any identity header on this request.
		for name := range r.Header {
			assert.False(s.t, strings.HasPrefix(name, "Alpacon-"), "unexpected %s on a connect challenge", name)
		}
		if r.Header.Get("Authorization") != testBearer {
			refuseJSON(w, http.StatusUnauthorized, "auth_authentication_failed")
			return
		}
		if s.challengeRefusal != nil {
			s.challengeRefusal.write(w)
			return
		}
	case "recover":
		assert.Empty(s.t, r.Header.Get("Authorization"), "a claim is proved by its key alone")
		message, err := identity.ChallengeIssuance{
			Purpose: "recover", WorkspaceID: testWorkspace, SourceID: r.Header.Get(agentlease.SourceHeader), ClientNonce: body.ClientNonce,
		}.Transcript()
		assert.NoError(s.t, err)
		assert.True(s.t, verifies(key, message, r.Header.Get(agentlease.ProofHeader)))
		if s.claims[key] == nil {
			refuseJSON(w, http.StatusNotFound, "api_not_found")
			return
		}
	default:
		s.t.Errorf("unexpected purpose %q", body.Purpose)
	}
	id := uuid.NewString()
	issued := testChallenge{purpose: body.Purpose, clientNonce: body.ClientNonce, key: key, nonce: random32(base64.RawURLEncoding)}
	s.challenges[id] = issued
	_ = json.NewEncoder(w).Encode(map[string]any{
		"protocol": 1, "workspace_id": testWorkspace, "salt": base64.RawURLEncoding.EncodeToString(s.salt),
		"challenge_id": id, "nonce": issued.nonce, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
	})
}

func verifies(key string, message []byte, signature string) bool {
	public, err := base64.RawURLEncoding.DecodeString(key)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(signature)
	return err == nil && ed25519.Verify(public, message, raw)
}

// redeem checks the proof of one request. Each challenge is good for one.
func (s *testAlpacon) redeem(r *http.Request, purpose string) (testChallenge, bool) {
	id, key := r.Header.Get(agentlease.ChallengeHeader), r.Header.Get(agentlease.KeyHeader)
	s.mu.Lock()
	issued, found := s.challenges[id]
	delete(s.challenges, id)
	s.vectors[r.Header.Get(agentlease.FingerprintHeader)] = true
	s.mu.Unlock()
	raw, err := base64.RawURLEncoding.DecodeString(r.Header.Get(agentlease.FingerprintHeader))
	assert.NoError(s.t, err)
	var fingerprint identity.Fingerprint
	if !assert.NoError(s.t, json.Unmarshal(raw, &fingerprint)) {
		return testChallenge{}, false
	}
	public, _ := base64.RawURLEncoding.DecodeString(key)
	message, err := identity.Proof{
		Purpose: purpose, WorkspaceID: testWorkspace, SubjectID: testServer, ChallengeID: id, Nonce: issued.nonce,
		Method: r.Method, Path: r.URL.Path, Fingerprint: fingerprint,
	}.Transcript(public)
	ok := assert.NoError(s.t, err) && assert.True(s.t, found, "the challenge is unknown or used") &&
		assert.Equal(s.t, purpose, issued.purpose) && (purpose == "connect" || assert.Equal(s.t, issued.key, key)) &&
		assert.True(s.t, verifies(key, message, r.Header.Get(agentlease.ProofHeader)))
	assert.Empty(s.t, r.Header.Get(agentlease.LeaseHeader))
	return issued, ok
}

func (s *testAlpacon) serveConnect(w http.ResponseWriter, r *http.Request) {
	assert.Equal(s.t, testBearer, r.Header.Get("Authorization"))
	if _, ok := s.redeem(r, "connect"); !ok {
		refuseJSON(w, http.StatusBadRequest, "clone_invalid_request")
		return
	}
	key := r.Header.Get(agentlease.KeyHeader)
	s.mu.Lock()
	s.connects = append(s.connects, key)
	refuse, owner, incumbent := s.refuse, s.owner, s.primary
	s.mu.Unlock()
	var refusal *testRefusal
	if refuse != nil {
		refusal = refuse(key)
	}
	if refusal == nil && incumbent == nil && key != owner {
		refusal = &testRefusal{status: http.StatusForbidden, code: "agent_lease_required"}
	}
	if refusal != nil && refusal.status != 0 {
		refusal.write(w)
		return
	}
	conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	if refusal != nil {
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(refusal.closeCode, refusal.closeText), time.Now().Add(time.Second))
		_, _, _ = conn.ReadMessage()
		return
	}
	socket := &testSocket{conn: conn, replies: make(chan map[string]any, 8), gone: make(chan struct{})}
	if incumbent != nil {
		go s.probe(incumbent, socket)
		s.read(socket)
		return
	}
	socket.connection, socket.secret = uuid.NewString(), random32(base64.StdEncoding)
	s.mu.Lock()
	s.primary = socket
	grant := s.grant
	s.mu.Unlock()
	socket.send("identity.admitted", map[string]any{
		"server_id": testServer, "host_generation": "7", "connection_id": socket.connection,
		"connection_secret": socket.secret, "grant_ms": grant.Milliseconds(),
	})
	s.read(socket)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.primary == socket && !s.halfOpen {
		s.primary = nil
	}
}

// release makes the server give up a connection. Until then a new one counts as a
// second host.
func (s *testAlpacon) release(socket *testSocket) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.primary == socket {
		s.primary = nil
	}
}

// drop loses a connection that the server already knows is gone.
func (s *testAlpacon) drop(socket *testSocket) {
	s.release(socket)
	_ = socket.conn.Close()
}

func (s *testAlpacon) read(socket *testSocket) {
	defer close(socket.gone)
	for {
		_, raw, err := socket.conn.ReadMessage()
		if err != nil {
			return
		}
		var message struct {
			Query string
			Data  map[string]any
		}
		assert.NoError(s.t, json.Unmarshal(raw, &message))
		s.mu.Lock()
		skip, grant := s.skipRenewal, s.grant
		s.mu.Unlock()
		switch {
		case message.Query != "identity.grant_renew":
			message.Data["query"] = message.Query
			socket.replies <- message.Data
		case !skip:
			message.Data["grant_ms"] = grant.Milliseconds()
			socket.send("identity.grant_renewed", message.Data)
		}
	}
}

// ask sends one probe message and waits for its answer. No answer gives nil.
func (s *testAlpacon) ask(socket *testSocket, query string, data map[string]any) map[string]any {
	data["nonce"] = random32(base64.StdEncoding)
	socket.send(query, data)
	var reply map[string]any
	select {
	case reply = <-socket.replies:
	case <-socket.gone:
		// The agent may close right after its answer.
		select {
		case reply = <-socket.replies:
		default:
		}
	case <-time.After(s.patience):
	}
	if reply != nil {
		for name, value := range data {
			assert.Equal(s.t, value, reply[name], "%s changed in the answer to %s", name, query)
		}
	}
	return reply
}

func (s *testAlpacon) probeIncumbent(incumbent *testSocket, probe string) map[string]any {
	return s.ask(incumbent, "identity.liveness_challenge", map[string]any{
		"probe_id": probe, "connection_id": incumbent.connection, "host_generation": "7",
	})
}

func (s *testAlpacon) probe(incumbent, candidate *testSocket) {
	end := func(code int, text string) {
		_ = candidate.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, text), time.Now().Add(time.Second))
	}
	probe := uuid.NewString()
	first := s.probeIncumbent(incumbent, probe)
	if first == nil {
		s.mu.Lock()
		if s.primary == incumbent {
			s.primary = nil
		}
		s.mu.Unlock()
		end(websocket.CloseTryAgainLater, "identity_authority_unavailable")
		return
	}
	second := s.ask(candidate, "identity.overlap_challenge", map[string]any{"probe_id": probe})
	if second == nil {
		end(closeIdentityWait, "identity_wait 120")
		return
	}
	owner, _ := recode(first["claim_public_key"].(string), base64.StdEncoding, base64.RawURLEncoding)
	claimant, _ := recode(second["claim_public_key"].(string), base64.StdEncoding, base64.RawURLEncoding)
	assert.NotEqual(s.t, owner, claimant)
	s.mu.Lock()
	s.doubles++
	s.owner = owner
	claim := s.claims[claimant]
	if claim == nil {
		claim = &testClaim{id: uuid.NewString(), state: "pending"}
		s.claims[claimant] = claim
	}
	s.mu.Unlock()
	end(closeClonePending, "clone_pending "+claim.id)
}

func (s *testAlpacon) serveClaim(w http.ResponseWriter, r *http.Request) {
	issued, ok := s.redeem(r, "recover")
	if !ok {
		refuseJSON(w, http.StatusUnauthorized, "auth_authentication_failed")
		return
	}
	raw, err := io.ReadAll(r.Body)
	assert.NoError(s.t, err)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.statusPath = append(s.statusPath, r.URL.Path)
	claim := s.claims[issued.key]
	if len(claim.refusals) > 0 {
		next := claim.refusals[0]
		claim.refusals = claim.refusals[1:]
		if next != (testRefusal{}) {
			next.write(w)
			return
		}
	}
	reply := map[string]string{"state": claim.state}
	switch id := r.PathValue("claim"); {
	case claim.conflict:
		refuseJSON(w, http.StatusConflict, "clone_identity_changed")
		return
	case id == "":
		reply["case_id"] = claim.id
	case id != claim.id:
		refuseJSON(w, http.StatusNotFound, "api_not_found")
		return
	}
	if r.PathValue("action") == "activate" {
		var body map[string]string
		assert.NoError(s.t, json.Unmarshal(raw, &body))
		commitment := sha256.Sum256([]byte(body["prospective_secret"]))
		assert.Equal(s.t, base64.RawURLEncoding.EncodeToString(commitment[:]), issued.clientNonce)
		assert.Equal(s.t, claim.target, body["target_id"])
		assert.Equal(s.t, "3", body["generation"])
		assert.Len(s.t, body, 3)
		claim.secrets = append(claim.secrets, body["prospective_secret"])
		if claim.loseReply {
			claim.loseReply = false
			refuseJSON(w, http.StatusBadGateway, "")
			return
		}
		reply = map[string]string{"server_id": claim.target, "generation": "3"}
	} else {
		var body map[string]string
		assert.NoError(s.t, json.Unmarshal(raw, &body))
		if digest, published := body["code_digest"]; published {
			assert.Equal(s.t, digest, issued.clientNonce)
			if claim.noCode || claim.state != "pending" {
				refuseJSON(w, http.StatusConflict, "clone_identity_changed")
				return
			}
			claim.digest = digest
			delete(body, "code_digest")
		}
		assert.Empty(s.t, body)
		if claim.state == "ready" {
			reply["target_id"], reply["generation"] = claim.target, "3"
		}
	}
	_ = json.NewEncoder(w).Encode(reply)
}

func (s *testAlpacon) setRefusals(refusals ...*testRefusal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuse = func(string) *testRefusal {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(refusals) == 0 {
			return nil
		}
		next := refusals[0]
		refusals = refusals[1:]
		return next
	}
}

func (s *testAlpacon) attempts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.connects...)
}

// state returns what the test reads while requests can still arrive.
func (s *testAlpacon) state() (doubles int, owner string, statusPath []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doubles, s.owner, append([]string(nil), s.statusPath...)
}

func (s *testAlpacon) caseOf(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.claims[key].id
}

func (s *testAlpacon) current() *testSocket {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.primary
}

// testAgent is one machine: a store with its runtime and a read loop.
type testAgent struct {
	t       *testing.T
	path    string
	store   *identity.Store
	runtime *Runtime
	lease   *agentlease.Lease
	alpacon *testAlpacon

	mu      sync.Mutex
	waits   []time.Duration
	errs    []error
	adopted []identity.Handoff
	work    chan string
	cancel  context.CancelFunc
	ended   chan struct{}
}

// newInstallation registers a server and returns the path of its store with the
// key that owns the server.
// testHost is the host of every installation unless a test replaces it.
var testHost = identity.Fingerprint{Version: 1, Platform: "linux", Firmware: hostID(1), OSInstall: hostID(1)}

func hostID(id byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{id}, 32))
}

func newInstallation(t *testing.T) (path, key string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "alpamon.db")
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	attempt, err := store.PrepareRegistration(t.Context())
	require.NoError(t, err)
	attempt, err = store.SealRegistration(t.Context(), attempt.ID, identity.Registration{
		Name: "test", Platform: "debian", Fingerprint: testHost,
	})
	require.NoError(t, err)
	require.NoError(t, store.BindRegistration(t.Context(), attempt.ID, testWorkspace, testServer, true))
	require.NoError(t, store.Close())
	return path, attempt.PublicKey
}

// admittedInstallation was admitted before, so only the server tells its copies apart.
func admittedInstallation(t *testing.T) (path, owner string) {
	t.Helper()
	path, owner = newInstallation(t)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	binding, err := store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	require.NoError(t, store.AcceptKey(t.Context(), testServer, binding.Keys[0]))
	require.NoError(t, store.Close())
	return path, owner
}

// copyInstallation copies the closed store at path, as a disk image does.
func copyInstallation(t *testing.T, path string) string {
	t.Helper()
	from, to := filepath.Dir(path), t.TempDir()
	require.NoError(t, filepath.WalkDir(from, func(name string, entry os.DirEntry, err error) error {
		if err != nil || name == from {
			return err
		}
		relative, err := filepath.Rel(from, name)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		target := filepath.Join(to, relative)
		if entry.IsDir() {
			if err := os.Mkdir(target, info.Mode().Perm()); err != nil {
				return err
			}
			return copySecurity(name, target)
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(target, data, info.Mode().Perm()); err != nil {
			return err
		}
		return copySecurity(name, target)
	}))
	return filepath.Join(to, filepath.Base(path))
}

func startAgent(t *testing.T, alpacon *testAlpacon, path string, options ...func(*Runtime)) *testAgent {
	t.Helper()
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	a := &testAgent{
		t: t, path: path, store: store, lease: &agentlease.Lease{}, alpacon: alpacon,
		work: make(chan string, 8), ended: make(chan struct{}),
	}
	a.lease.Protect()
	a.runtime = New(Config{
		Store: store, Lease: a.lease, Client: &http.Client{}, ServerURL: alpacon.url, ServerID: testServer, Authorization: testBearer,
		Adopt: func(handoff identity.Handoff) error {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.adopted = append(a.adopted, handoff)
			return nil
		},
		Fingerprint: func(_ context.Context, salt []byte, skipCloud bool) (identity.Fingerprint, error) {
			assert.Equal(t, alpacon.salt, salt)
			assert.True(t, skipCloud)
			return testHost, nil
		},
	})
	a.runtime.random = func() float64 { return 0.5 }
	a.runtime.sleep = func(ctx context.Context, d time.Duration) error {
		a.mu.Lock()
		a.waits = append(a.waits, d)
		a.mu.Unlock()
		return sleep(ctx, 5*time.Millisecond)
	}
	for _, option := range options {
		option(a.runtime)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	go a.run(ctx)
	t.Cleanup(a.stop)
	return a
}

func testDial(ctx context.Context, url string, header http.Header) (*websocket.Conn, error) {
	conn, resp, err := websocket.DefaultDialer.DialContext(ctx, url, header)
	if err == nil || resp == nil {
		return conn, err
	}
	return nil, runner.NewHandshakeError(resp, err)
}

func (a *testAgent) run(ctx context.Context) {
	defer close(a.ended)
	url := "ws" + strings.TrimPrefix(a.alpacon.url, "http") + connectPath
	for ctx.Err() == nil {
		conn, err := a.runtime.Dial(ctx, url, http.Header{"Authorization": {testBearer}}, testDial)
		if err != nil {
			a.mu.Lock()
			a.errs = append(a.errs, err)
			a.mu.Unlock()
			_ = sleep(ctx, 5*time.Millisecond)
			continue
		}
		_ = conn.SetReadDeadline(time.Time{})
		for {
			_, message, err := conn.ReadMessage()
			if err != nil {
				break
			}
			work, err := a.runtime.Receive(ctx, conn, message)
			if err != nil {
				break
			}
			if work != nil {
				a.work <- string(message)
			}
		}
		a.runtime.Retire(conn, true)
	}
}

// stop ends the process as a restart does: retire the connection, then release the store.
func (a *testAgent) stop() {
	a.runtime.Stop()
	a.cancel()
	<-a.ended
	if err := a.store.Close(); err != identity.ErrStoreClosed {
		assert.NoError(a.t, err)
	}
}

func (a *testAgent) waited() []time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]time.Duration(nil), a.waits...)
}

func (a *testAgent) failures() []error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]error(nil), a.errs...)
}

func (a *testAgent) handoffs() []identity.Handoff {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]identity.Handoff(nil), a.adopted...)
}

func (a *testAgent) keys() []string {
	binding, err := a.store.Binding(context.Background(), testServer)
	require.NoError(a.t, err)
	var keys []string
	for _, key := range binding.Keys {
		keys = append(keys, key.PublicKey)
	}
	return keys
}

// admitted waits for a live grant that is not previous.
func (a *testAgent) admitted(previous *agentlease.Grant) *agentlease.Grant {
	a.t.Helper()
	var grant *agentlease.Grant
	require.Eventually(a.t, func() bool {
		current, err := a.lease.Current()
		grant = current
		return err == nil && current != previous
	}, 10*time.Second, 2*time.Millisecond, "the agent was not admitted")
	return grant
}

func seconds(values ...float64) []time.Duration {
	result := make([]time.Duration, len(values))
	for i, value := range values {
		result[i] = time.Duration(value * float64(time.Second))
	}
	return result
}

func retryAfter(d int) string { return strconv.Itoa(d) }

func newRedirect(t *testing.T, target string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(server.Close)
	return server.URL
}
