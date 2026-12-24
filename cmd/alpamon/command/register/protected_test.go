//go:build !windows

package register

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/filemark"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testWorkspace = "13572468-9abc-def0-1234-001122334455"

type storedServer struct {
	id, key, token string
	body           []byte
}

// identityServer is a workspace that registers servers with an installation key. It
// checks each proof and creates one server for each attempt.
type identityServer struct {
	t          *testing.T
	mu         sync.Mutex
	salt       []byte
	challenges map[string][2]string // ID to nonce and commitment
	servers    map[string]*storedServer
	deleted    []string
	bodies     []string
	// answer can replace the answer to the next registration. With after the
	// server is created first.
	answer func(w http.ResponseWriter)
	after  bool
	// prefix is where the workspace is. Every other path redirects there.
	prefix string
	// redirect replaces every answer.
	redirect func(w http.ResponseWriter, r *http.Request)
	// refuse replaces the answer to every challenge.
	refuse func(w http.ResponseWriter)
}

func newIdentityServer(t *testing.T) *identityServer {
	t.Helper()
	s := &identityServer{t: t, salt: make([]byte, 32), challenges: map[string][2]string{}, servers: map[string]*storedServer{}}
	server := httptest.NewTLSServer(s)
	withRecoveryTestEnv(t, func(http.ResponseWriter, *http.Request) { t.Error("the request went to another server") })
	t.Cleanup(server.Close)
	serverURL = server.URL
	caCert = filepath.Join(t.TempDir(), "ca.pem")
	authority := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	require.NoError(t, os.WriteFile(caCert, authority, 0o600))
	previous := collectFingerprintFn
	t.Cleanup(func() { collectFingerprintFn = previous })
	onHost("host-a")
	return s
}

func onHost(id string) { inContainer(id, id) }

// inContainer runs register in one of several OS installations on a machine.
func inContainer(machine, id string) {
	digest := func(value string) string {
		sum := sha256.Sum256([]byte(value))
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	collectFingerprintFn = func(context.Context, []byte, bool) (identity.Fingerprint, error) {
		return identity.Fingerprint{Version: 1, Platform: "linux", Firmware: digest(machine), OSInstall: digest(id)}, nil
	}
}

// outputOf returns what run prints for the operator.
func outputOf(t *testing.T, run func()) string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "output")
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	stdout := os.Stdout
	os.Stdout = file
	defer func() { os.Stdout = stdout }()
	run()
	text, err := os.ReadFile(file.Name())
	require.NoError(t, err)
	return string(text)
}

func (s *identityServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.redirect != nil {
		s.redirect(w, r)
		return
	}
	path, moved := strings.CutPrefix(r.URL.Path, s.prefix)
	if !moved {
		http.Redirect(w, r, s.prefix+r.URL.Path, http.StatusPermanentRedirect)
		return
	}
	r.URL.Path = path
	body, err := io.ReadAll(r.Body)
	assert.NoError(s.t, err)
	refuse := func(status int, code string) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"code":"`+code+`"}`)
	}
	switch {
	case r.Method == http.MethodDelete:
		s.deleted = append(s.deleted, parseUnregisterID(r.URL.Path))
	case r.URL.Path == "/api/servers/agent-identity/challenge/":
		if s.refuse != nil {
			s.refuse(w)
			return
		}
		var request struct {
			Purpose     string
			ClientNonce string `json:"client_nonce"`
		}
		assert.NoError(s.t, json.Unmarshal(body, &request))
		if request.Purpose == "connect" {
			assert.Contains(s.t, r.Header.Get("Authorization"), `id="`)
		} else {
			assert.Equal(s.t, "register", request.Purpose)
		}
		id, nonce := uuid.NewString(), sha256.Sum256([]byte(uuid.NewString()))
		issued := base64.RawURLEncoding.EncodeToString(nonce[:])
		s.challenges[id] = [2]string{issued, request.ClientNonce}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"protocol": 1, "workspace_id": testWorkspace, "salt": base64.RawURLEncoding.EncodeToString(s.salt),
			"challenge_id": id, "nonce": issued, "expires_at": "2026-12-23T00:00:00Z",
		})
	case r.URL.Path == "/api/servers/servers/register/":
		id, key := r.Header.Get("Alpacon-Identity-Challenge"), r.Header.Get("Alpacon-Identity-Key")
		if r.Header.Get("Authorization") == "" {
			refuse(http.StatusUnauthorized, "auth_not_authenticated")
			return
		}
		s.bodies = append(s.bodies, string(body))
		if id == "" && r.Header.Get("Alpacon-Identity-Protocol") == "1" {
			refuse(http.StatusBadRequest, "clone_invalid_request")
			return
		}
		if id == "" {
			s.t.Error("an unprotected registration reached a workspace that protects its servers")
			return
		}
		issued, known := s.challenges[id]
		delete(s.challenges, id)
		if !known {
			refuse(http.StatusUnauthorized, "auth_authentication_failed")
			return
		}
		var request struct {
			Name        string
			Fingerprint identity.Fingerprint `json:"host_fingerprint"`
			Attempt     string               `json:"registration_attempt"`
			Secret      string               `json:"prospective_secret"`
		}
		assert.NoError(s.t, json.Unmarshal(body, &request))
		commitment := sha256.Sum256([]byte(request.Secret))
		assert.Equal(s.t, issued[1], base64.RawURLEncoding.EncodeToString(commitment[:]))
		public, err := base64.RawURLEncoding.DecodeString(key)
		assert.NoError(s.t, err)
		signature, err := base64.RawURLEncoding.DecodeString(r.Header.Get("Alpacon-Identity-Proof"))
		assert.NoError(s.t, err)
		message, err := identity.Proof{
			Purpose: "register", WorkspaceID: testWorkspace, SubjectID: request.Attempt, ChallengeID: id, Nonce: issued[0],
			Method: r.Method, Path: r.URL.Path, Fingerprint: request.Fingerprint, RegistrationBody: body,
		}.Transcript(public)
		assert.NoError(s.t, err)
		if !ed25519.Verify(public, message, signature) {
			s.t.Error("the proof does not match the request")
			return
		}
		answer := s.answer
		s.answer = nil
		if answer != nil && !s.after {
			answer(w)
			return
		}
		server := s.servers[request.Attempt]
		if server == nil {
			for _, other := range s.servers {
				assert.NotEqual(s.t, other.key, key, "two servers share a key")
			}
			server = &storedServer{id: uuid.NewString(), key: key, token: request.Secret, body: body}
			s.servers[request.Attempt] = server
		} else if server.key != key || !bytes.Equal(server.body, body) {
			refuse(http.StatusBadRequest, "clone_invalid_request")
			return
		}
		if answer != nil {
			answer(w)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": server.id, "name": request.Name, "identity_protocol": 1, "registration_result": "created"})
	default:
		http.NotFound(w, r)
	}
}

func drop(w http.ResponseWriter) {
	conn, _, _ := w.(http.Hijacker).Hijack()
	_ = conn.Close()
}

// only returns the one server that was created.
func (s *identityServer) only() *storedServer {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	require.Len(s.t, s.servers, 1)
	for _, server := range s.servers {
		return server
	}
	return nil
}

func binding(t *testing.T, server string) (identity.Binding, error) {
	t.Helper()
	path, err := identityPathFn()
	require.NoError(t, err)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	defer func() { assert.NoError(t, store.Close()) }()
	return store.Binding(t.Context(), server)
}

// assertProtected checks that the agent can start as server.
func assertProtected(t *testing.T, server *storedServer) {
	t.Helper()
	conf, err := config.ReadServer(configPath)
	require.NoError(t, err)
	assert.Equal(t, server.id, conf.ID)
	assert.Equal(t, server.token, conf.Key)
	bound, err := binding(t, server.id)
	require.NoError(t, err)
	assert.Equal(t, server.key, bound.Keys[0].PublicKey)
	assert.Equal(t, testWorkspace, bound.WorkspaceID)
	assert.True(t, bound.SkipCloud, "--no-cloud-probe has to stay with the server")
}

// startsAgent stands in for the service, which needs the store that register had.
// The server admits its first connection.
func startsAgent(t *testing.T) *int {
	t.Helper()
	started := 0
	startServiceFn = func() error {
		conf, err := config.ReadServer(configPath)
		require.NoError(t, err)
		path, err := identityPathFn()
		require.NoError(t, err)
		store, err := identity.OpenAt(t.Context(), path)
		require.NoError(t, err, "register still holds the store")
		started++
		bound, err := store.Binding(t.Context(), conf.ID)
		if err == nil {
			err = store.AcceptKey(t.Context(), conf.ID, bound.Keys[0])
		}
		return errors.Join(err, store.Close())
	}
	return &started
}

func TestAWorkspaceWithInstallationKeysProtectsANewServer(t *testing.T) {
	server := newIdentityServer(t)
	started := startsAgent(t)
	require.NoError(t, runRegister(testCmd(), nil))
	assertProtected(t, server.only())
	assert.Equal(t, 1, *started)
	require.ErrorContains(t, runRegister(testCmd(), nil), "already registered")
	assert.Empty(t, server.deleted)
}

// Without the feature a registration sends the same bytes as before, and leaves
// nothing behind that says otherwise.
func TestAWorkspaceWithoutInstallationKeysRegistersAsBefore(t *testing.T) {
	var body, authorization string
	var headers http.Header
	cfg := withRecoveryTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		body, authorization, headers = string(data), r.Header.Get("Authorization"), r.Header.Clone()
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"new-id","key":"new-key","name":"test-server"}`)
	})
	tags = map[string]string{"env": "prod"}
	require.NoError(t, runRegister(testCmd(), nil))
	detected, err := detectPlatformFn()
	require.NoError(t, err)
	assert.Equal(t, `{"name":"test-server","platform":"`+detected+`","tags":{"env":"prod"}}`, body)
	assert.Equal(t, `token="test-token"`, authorization)
	// An older server has no error code for the unknown route, and ignores this.
	for name, value := range headers {
		if strings.HasPrefix(name, "Alpacon-") {
			assert.Equal(t, "Alpacon-Identity-Protocol: 1", name+": "+strings.Join(value, ","))
		}
	}
	assert.Contains(t, headers, "Alpacon-Identity-Protocol")
	conf, err := config.ReadServer(cfg)
	require.NoError(t, err)
	assert.Equal(t, "new-id", conf.ID)
	path, _ := identityPathFn()
	assert.NoFileExists(t, path)
}

func TestAWorkspaceThatOffersNoKeysGetsTheReleasedRequest(t *testing.T) {
	withRecoveryTestEnv(t, nil)
	var headers http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/challenge/") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"code":"api_not_found"}`)
			return
		}
		headers = r.Header.Clone()
		mockRegisterServer("new-id", nil)(w, r)
	}))
	defer server.Close()
	serverURL = server.URL
	require.NoError(t, runRegister(testCmd(), nil))
	for name := range headers {
		assert.False(t, strings.HasPrefix(name, "Alpacon-"), "%s was sent", name)
	}
}

// A proxy can answer for a workspace that protects its servers.
func TestAProxyNeverLeadsToAnUnprotectedServer(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			server := newIdentityServer(t)
			server.refuse = func(w http.ResponseWriter) { w.WriteHeader(status); _, _ = io.WriteString(w, "<h1>Blocked</h1>") }
			require.ErrorContains(t, runRegister(testCmd(), nil), "has to let /api/servers/agent-identity/ through")
			assert.Len(t, server.bodies, 1)
			assert.Empty(t, server.servers)
			assert.NoFileExists(t, configPath)
		})
	}
}

// A hangup of a Websh session comes between the stop and the start.
func TestASignalNeverLeavesAnUnprotectedAgentStopped(t *testing.T) {
	for _, sent := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sent.String(), func(t *testing.T) {
			withRecoveryTestEnv(t, mockRegisterServer("new-id", nil))
			writeConf(t, configPath, serverURL, "old-id", "old-key")
			stopServiceFn = func() error {
				require.NoError(t, syscall.Kill(os.Getpid(), sent))
				time.Sleep(200 * time.Millisecond)
				return nil
			}
			starts := 0
			startServiceFn = func() error { starts++; return nil }
			force = true
			require.NoError(t, runRegister(testCmd(), nil))
			assert.Equal(t, 1, starts)
		})
	}
}

// A broken database never kept a server from being registered.
func TestABrokenDatabaseWithoutAKeyChangesNothing(t *testing.T) {
	withRecoveryTestEnv(t, mockRegisterServer("new-id", nil))
	path, _ := identityPathFn()
	require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("broken", 500)), 0o600))
	require.NoError(t, runRegister(testCmd(), nil))
}

func TestAnUnclearAnswerNeverRegistersWithoutAKey(t *testing.T) {
	server := newIdentityServer(t)
	server.refuse = func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	cmd := testCmd()
	cmd.SetContext(ctx)
	require.Error(t, runRegister(cmd, nil))
	assert.Empty(t, server.bodies)
	assert.NoFileExists(t, configPath)
}

func TestALostAnswerNeverMakesASecondServer(t *testing.T) {
	server := newIdentityServer(t)
	server.answer, server.after = drop, true
	require.NoError(t, runRegister(testCmd(), nil))
	assertProtected(t, server.only())
	assert.Len(t, server.bodies, 2)
	assert.Equal(t, server.bodies[0], server.bodies[1])
}

// Each step can be the last one of a run. The next run ends with the same server,
// also when it is a --force again.
func TestTheNextRunFinishesARegistration(t *testing.T) {
	for _, again := range []bool{false, true} {
		t.Run(fmt.Sprintf("force=%t", again), func(t *testing.T) { testTheNextRun(t, again) })
	}
}

func testTheNextRun(t *testing.T, again bool) {
	for name, stop := range map[string]func(t *testing.T, server *identityServer, cancel func()){
		"after the server was created": func(_ *testing.T, server *identityServer, cancel func()) {
			server.answer, server.after = func(w http.ResponseWriter) { cancel(); drop(w) }, true
		},
		"before the configuration": func(*testing.T, *identityServer, func()) {
			writeConfigFileFn = func(*RegisterResponse) error { return errors.New("disk full") }
		},
		"after the configuration": func(t *testing.T, _ *identityServer, _ func()) {
			writeConfigFileFn = func(response *RegisterResponse) error {
				require.NoError(t, writeConfigFile(response))
				panic("crash")
			}
			noRollback = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := newIdentityServer(t)
			started := startsAgent(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stop(t, server, cancel)
			cmd := testCmd()
			cmd.SetContext(ctx)
			func() {
				defer func() { _ = recover() }()
				require.Error(t, runRegister(cmd, nil))
			}()
			created := server.only()
			assert.Zero(t, *started)
			writeConfigFileFn, noRollback, force = writeConfigFile, false, again
			require.NoError(t, runRegister(testCmd(), nil))
			assert.Same(t, created, server.only())
			assertProtected(t, created)
			assert.Equal(t, 1, *started)
			assert.Empty(t, server.deleted, "a protected server was unregistered")
		})
	}
}

func TestARefusalEndsOnlyAnAttemptThatCannotSucceed(t *testing.T) {
	for name, tc := range map[string]struct {
		status  int
		body    string
		message string
		again   bool // whether the next run repeats the attempt
	}{
		"plan limit":   {402, `{"code":"server_limit_exceeded"}`, "plan", true},
		"invalid":      {400, `{"code":"clone_invalid_request"}`, "registration failed (status 400)", false},
		"not allowed":  {403, `{"code":"permission_denied"}`, "registration failed (status 403)", false},
		"missing tags": {409, `{"code":"server_tags_required_policy_key_missing"}`, "registration failed (status 409)", false},
		"key in use":   {409, `{"code":"clone_identity_changed"}`, "use --force to give it up", true},
	} {
		t.Run(name, func(t *testing.T) {
			server := newIdentityServer(t)
			server.answer = func(w http.ResponseWriter) { w.WriteHeader(tc.status); _, _ = io.WriteString(w, tc.body) }
			require.ErrorContains(t, runRegister(testCmd(), nil), tc.message)
			assert.NoFileExists(t, configPath)
			require.NoError(t, runRegister(testCmd(), nil))
			assertProtected(t, server.only())
			require.Len(t, server.bodies, 2)
			assert.Equal(t, tc.again, server.bodies[0] == server.bodies[1])
		})
	}
}

func TestARegistrationWithAKeyNeedsVerifiedTLS(t *testing.T) {
	server := newIdentityServer(t)
	sslVerify = false
	require.ErrorContains(t, runRegister(testCmd(), nil), "verified TLS connection")
	sslVerify = true
	plain := httptest.NewServer(server)
	defer plain.Close()
	serverURL = plain.URL
	require.ErrorContains(t, runRegister(testCmd(), nil), "use an https:// URL")
	assert.Empty(t, server.bodies)
}

// The server may exist after a try without an answer, whatever comes next.
func TestARefusalNeverEndsAnAttemptThatMayHaveSucceeded(t *testing.T) {
	for status, code := range map[int]string{http.StatusBadRequest: "server_invalid_name", http.StatusForbidden: "permission_denied"} {
		for _, giveUp := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d force=%t", status, giveUp), func(t *testing.T) {
				server := newIdentityServer(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				server.answer, server.after = func(w http.ResponseWriter) { cancel(); drop(w) }, true
				cmd := testCmd()
				cmd.SetContext(ctx)
				require.Error(t, runRegister(cmd, nil))
				created := server.only()

				server.answer, server.after = func(w http.ResponseWriter) {
					w.WriteHeader(status)
					_, _ = io.WriteString(w, `{"code":"`+code+`"}`)
				}, false
				force = giveUp
				message := map[bool]string{false: "with the token of that try", true: "was given up"}[giveUp]
				require.ErrorContains(t, runRegister(testCmd(), nil), message)
				force = false
				require.NoError(t, runRegister(testCmd(), nil))
				if giveUp {
					assert.Len(t, server.servers, 2)
					return
				}
				assertProtected(t, created)
				assert.Same(t, created, server.only())
			})
		}
	}
}

// A proxy can answer after the server was created.
func TestAnUnknownAnswerNeverEndsAnAttempt(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{400, "<h1>Refused</h1>"},
		{403, "<h1>Refused</h1>"},
		{400, `{"code":"refused_by_filter"}`},
		{403, `{"code":"refused_by_filter"}`},
		{409, `{"code":"refused_by_filter"}`},
		{403, `{"code":"clone_invalid_request"}`}, // Alpacon sends it with a 400
	} {
		for _, giveUp := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d %s force=%t", tc.status, tc.body, giveUp), func(t *testing.T) {
				server := newIdentityServer(t)
				server.after = true
				for _, force = range []bool{false, giveUp} {
					server.answer = func(w http.ResponseWriter) {
						w.WriteHeader(tc.status)
						_, _ = io.WriteString(w, tc.body)
					}
					err := runRegister(testCmd(), nil)
					require.ErrorContains(t, err, fmt.Sprintf("registration failed (status %d): %s", tc.status, tc.body))
					assert.Contains(t, err.Error(), "run the same command again")
				}
				force = false
				require.NoError(t, runRegister(testCmd(), nil))
				assertProtected(t, server.only())
				require.Len(t, server.bodies, 3)
				assert.Equal(t, server.bodies[0], server.bodies[1])
				assert.Equal(t, server.bodies[0], server.bodies[2])
			})
		}
	}
}

// While the agent is stopped, no signal may end the command before the agent runs
// again. A Websh session gets a hangup when the agent stops.
func TestASignalNeverLeavesTheAgentStopped(t *testing.T) {
	for _, sent := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		for _, keep := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v no-rollback=%t", sent, keep), func(t *testing.T) {
				server := newIdentityServer(t)
				startsAgent(t)
				require.NoError(t, runRegister(testCmd(), nil))
				first := server.only()
				path, _ := identityPathFn()
				running, err := identity.OpenAt(t.Context(), path)
				require.NoError(t, err)
				stopServiceFn = func() error {
					require.NoError(t, running.Close())
					require.NoError(t, syscall.Kill(os.Getpid(), sent))
					time.Sleep(200 * time.Millisecond)
					return nil
				}
				starts := 0
				startServiceFn = func() error {
					if starts++; starts == 1 {
						return errors.New("the signal ended this as well")
					}
					return nil
				}
				force, noRollback = true, keep
				require.ErrorContains(t, runRegister(testCmd(), nil), "interrupted; run the same command again")
				assert.Equal(t, 2, starts)
				assertProtected(t, first)
				assert.Len(t, server.bodies, 1, "nothing is registered after the signal")
			})
		}
	}
}

func TestAFailureStartsTheAgentAgainWithoutRollback(t *testing.T) {
	server := newIdentityServer(t)
	started := startsAgent(t)
	require.NoError(t, runRegister(testCmd(), nil))
	path, _ := identityPathFn()
	running, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	stopServiceFn = running.Close
	force, noRollback = true, true
	server.answer = func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }
	require.Error(t, runRegister(testCmd(), nil))
	assert.Equal(t, 2, *started)
}

// Containers on one machine share its firmware.
func TestAnotherContainerNeverTakesARegistration(t *testing.T) {
	for name, stop := range map[string]func(){
		"not configured": func() { writeConfigFileFn = func(*RegisterResponse) error { return errors.New("disk full") } },
		"never started":  func() { startServiceFn = func() error { return errors.New("no service manager") } },
	} {
		t.Run(name, func(t *testing.T) {
			server := newIdentityServer(t)
			inContainer("machine", "first")
			stop()
			_ = runRegister(testCmd(), nil)
			source := server.only()
			writeConfigFileFn = writeConfigFile
			started := startsAgent(t)

			inContainer("machine", "second")
			require.ErrorContains(t, runRegister(testCmd(), nil), "use --force to register this host as a new server")
			assert.Zero(t, *started)
			force = true
			require.NoError(t, runRegister(testCmd(), nil))
			conf, err := config.ReadServer(configPath)
			require.NoError(t, err)
			assert.NotEqual(t, source.id, conf.ID)
			assert.Len(t, server.servers, 2)
		})
	}
}

// copyFiles copies a directory as a container image does: with its modes, into new files.
func copyFiles(t *testing.T, from string) string {
	t.Helper()
	to := filepath.Join(t.TempDir(), "copy")
	require.NoError(t, os.CopyFS(to, os.DirFS(from)))
	require.NoError(t, filepath.WalkDir(from, func(name string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(from, name)
		if err != nil {
			return err
		}
		return os.Chmod(filepath.Join(to, relative), info.Mode().Perm())
	}))
	return to
}

// A copied container can look like its source in everything but its files.
func TestACopiedContainerNeverTakesARegistration(t *testing.T) {
	for name, stop := range map[string]func(){
		"not configured": func() { writeConfigFileFn = func(*RegisterResponse) error { return errors.New("disk full") } },
		"never started":  func() { startServiceFn = func() error { return errors.New("no service manager") } },
	} {
		t.Run(name, func(t *testing.T) {
			server := newIdentityServer(t)
			stop()
			_ = runRegister(testCmd(), nil)
			source := server.only()
			writeConfigFileFn = writeConfigFile
			started := startsAgent(t)

			path, err := identityPathFn()
			require.NoError(t, err)
			copied := copyFiles(t, filepath.Dir(path))
			identityPathFn = func() (string, error) { return filepath.Join(copied, filepath.Base(path)), nil }
			require.ErrorContains(t, runRegister(testCmd(), nil), "use --force to register this host as a new server")
			assert.Zero(t, *started)
			assert.Same(t, source, server.only())
			assert.Len(t, server.bodies, 1)
		})
	}
}

// The agent would refuse to connect later, and the server would stay offline.
func TestAHostThatCannotMarkItsKeyIsNotRegistered(t *testing.T) {
	server := newIdentityServer(t)
	previous := filemark.Read
	t.Cleanup(func() { filemark.Read = previous })
	for _, force = range []bool{false, true} {
		filemark.Read = func(*os.File) (string, error) { return "", syscall.EACCES }
		err := runRegister(testCmd(), nil)
		require.ErrorIs(t, err, syscall.EACCES)
		assert.Contains(t, err.Error(), "then try again")
		assert.Empty(t, server.bodies, "the registration was sent")
		assert.Empty(t, server.servers)
		assert.NoFileExists(t, configPath)
	}
	filemark.Read, force = previous, false
	require.NoError(t, runRegister(testCmd(), nil))
	assertProtected(t, server.only())
}

func TestARerunTellsWhatTheEarlierRunRegistered(t *testing.T) {
	const kept = "asked for the name web-1 and the tags env=prod, role=web, and the server keeps what it got then"
	for name, stop := range map[string]func(){
		"not configured": func() { writeConfigFileFn = func(*RegisterResponse) error { return errors.New("disk full") } },
		"never started":  func() { startServiceFn = func() error { return errors.New("no service manager") } },
	} {
		t.Run(name, func(t *testing.T) {
			newIdentityServer(t)
			serverName, tags = "web-1", map[string]string{"role": "web", "env": "prod"}
			stop()
			_ = runRegister(testCmd(), nil)
			assert.NotContains(t, outputOf(t, func() { _ = runRegister(testCmd(), nil) }), kept)
			serverName = "web-2"
			assert.Contains(t, outputOf(t, func() { _ = runRegister(testCmd(), nil) }), kept)
			serverName, tags = "web-1", map[string]string{"role": "db"}
			assert.Contains(t, outputOf(t, func() { _ = runRegister(testCmd(), nil) }), kept)
		})
	}
}

func TestUnregisterLeavesAProtectedServerInTheConsole(t *testing.T) {
	server := newIdentityServer(t)
	startsAgent(t)
	require.NoError(t, runRegister(testCmd(), nil))
	id := server.only().id
	text := outputOf(t, func() { require.NoError(t, runUnregister(testCmd(), nil)) })
	assert.Contains(t, text, "Server "+id+" stays in Alpacon; remove it there.")
	assert.NotContains(t, text, "best-effort")
	assert.Empty(t, server.deleted, "the server refuses this request")
	assert.NoFileExists(t, configPath)
	path, err := identityPathFn()
	require.NoError(t, err)
	files := filepath.Join(filepath.Dir(path), "identity")
	assert.Contains(t, text, "The registration key and the credential files stay on this host, in "+path+" and "+files+".")
	assert.FileExists(t, path)
	kept, err := os.ReadDir(files)
	require.NoError(t, err)
	assert.NotEmpty(t, kept)
}

// The agent does not start in this state, so the commands say what to put back. None
// sends the credential to the other server.
func TestTheCommandsTellThatACredentialBelongsToAnotherServer(t *testing.T) {
	server := newIdentityServer(t)
	previous := effectiveUID
	t.Cleanup(func() { effectiveUID = previous })
	effectiveUID = func() int { return 0 }
	startsAgent(t)
	require.NoError(t, runRegister(testCmd(), nil))
	id, claim := server.only().id, uuid.NewString()
	path, err := identityPathFn()
	require.NoError(t, err)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	_, err = store.ProposeCandidate(t.Context(), id, uuid.NewString())
	require.NoError(t, err)
	require.NoError(t, store.SetCase(t.Context(), id, claim))
	secret, err := store.PrepareHandoff(t.Context(), claim)
	require.NoError(t, err)
	target := uuid.NewString()
	require.NoError(t, store.CommitHandoff(t.Context(), serverURL, id, target))
	require.NoError(t, store.Close())
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a request went to the other server") }))
	t.Cleanup(other.Close)

	for _, conf := range [][3]string{{other.URL, id, "old-key"}, {other.URL, target, "old-key"}, {other.URL, target, secret}, {serverURL, target, "old-key"}} {
		writeConf(t, configPath, conf[0], conf[1], conf[2])
		var out strings.Builder
		err = showCode(t.Context(), &out)
		require.ErrorIs(t, err, identity.ErrOtherServer)
		assert.Empty(t, out.String())
		text := outputOf(t, func() { require.NoError(t, runUnregister(testCmd(), nil)) })
		for _, said := range []string{err.Error(), text} {
			assert.Contains(t, said, "url = "+serverURL+" and id = "+id+" back")
			assert.NotContains(t, said, secret)
		}
		assert.NoFileExists(t, configPath)
	}
	assert.Empty(t, server.deleted)

	// The file as it was, and one that holds the new credential, are as usual.
	writeConf(t, configPath, serverURL, id, "old-key")
	var out strings.Builder
	require.ErrorIs(t, showCode(t.Context(), &out), identity.ErrReplaced)
	writeConf(t, configPath, serverURL, target, secret)
	require.NoError(t, showCode(t.Context(), &out))
	store, err = identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	_, found, err := store.PendingHandoff(t.Context(), id)
	require.NoError(t, err)
	assert.True(t, found, "the credential stays stored")
	require.NoError(t, store.Close())

	// A check that fails says so too.
	require.NoError(t, os.Chmod(path, 0o666))
	text := outputOf(t, func() { require.NoError(t, runUnregister(testCmd(), nil)) })
	assert.Contains(t, text, "Warning: it is not clear whether this host stores a new credential")
	assert.NotContains(t, text, secret)
	assert.NoFileExists(t, configPath)
	assert.Empty(t, server.deleted)
}

// The reader may sit at a copy, so the host comes before the key.
func TestShowCodeOfAServerThatAcceptsNoKey(t *testing.T) {
	server := newIdentityServer(t)
	previous := effectiveUID
	t.Cleanup(func() { effectiveUID = previous })
	effectiveUID = func() int { return 0 }
	startsAgent(t)
	require.NoError(t, runRegister(testCmd(), nil))
	id := server.only().id
	path, err := identityPathFn()
	require.NoError(t, err)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	show := func() string {
		var out strings.Builder
		require.NoError(t, showCode(t.Context(), &out))
		return out.String()
	}
	assert.NotContains(t, show(), "original server")

	host, err := collectFingerprintFn(t.Context(), nil, true)
	require.NoError(t, err)
	require.NoError(t, store.NewRecoveryKey(t.Context(), id, host))
	bound, err := store.Binding(t.Context(), id)
	require.NoError(t, err)
	key, text := bound.Recovery.PublicKey, show()
	name, err := os.Hostname()
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(text, "This host is "+name+", with the IP address 127.0.0.1.\n"), text)
	assert.Less(t, strings.Index(text, "hypervisor or inventory"), strings.Index(text, key))

	onHost("host-b")
	text = show()
	assert.NotContains(t, text, key, "a copy must not show the key of its source")
	assert.Contains(t, text, "no key of its own yet")
	inContainer("host-a", "host-b")
	var unclear strings.Builder
	require.ErrorContains(t, showCode(t.Context(), &unclear), "not clear that this host made its key")
	assert.Empty(t, unclear.String())
	server.refuse = func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }
	var out strings.Builder
	require.ErrorContains(t, showCode(t.Context(), &out), "the key is not shown")
	assert.Empty(t, out.String())
}

func TestShowCodeOnAHostWithOnlyAMachineID(t *testing.T) {
	server := newIdentityServer(t)
	previous := effectiveUID
	t.Cleanup(func() { effectiveUID = previous })
	effectiveUID = func() int { return 0 }
	onBareHost(identity.Evidence{BootID: "boot-1"})
	startsAgent(t)
	require.NoError(t, runRegister(testCmd(), nil))
	path, err := identityPathFn()
	require.NoError(t, err)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	host, err := collectFingerprintFn(t.Context(), nil, true)
	require.NoError(t, err)
	require.NoError(t, store.NewRecoveryKey(t.Context(), server.only().id, host))
	bound, err := store.Binding(t.Context(), server.only().id)
	require.NoError(t, err)
	var out strings.Builder
	require.NoError(t, showCode(t.Context(), &out))
	assert.Contains(t, out.String(), bound.Recovery.PublicKey)
}

func TestForceGivesUpAKeyInUse(t *testing.T) {
	server := newIdentityServer(t)
	conflict := func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"code":"clone_identity_changed"}`)
	}
	server.answer = conflict
	require.Error(t, runRegister(testCmd(), nil))
	force = true
	server.answer = conflict
	require.Error(t, runRegister(testCmd(), nil))
	require.NoError(t, runRegister(testCmd(), nil))
	require.Len(t, server.bodies, 3)
	assert.Equal(t, server.bodies[0], server.bodies[1])
	assert.NotEqual(t, server.bodies[1], server.bodies[2])
}

// A disk that was copied in the middle of a registration must not finish it.
func TestACopyNeverFinishesTheRegistrationOfItsSource(t *testing.T) {
	for name, lose := range map[string]func(server *identityServer, cancel func()){
		"answer lost": func(server *identityServer, cancel func()) {
			server.answer, server.after = func(w http.ResponseWriter) { cancel(); drop(w) }, true
		},
		"not configured": func(*identityServer, func()) {
			writeConfigFileFn = func(*RegisterResponse) error { return errors.New("disk full") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := newIdentityServer(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			lose(server, cancel)
			cmd := testCmd()
			cmd.SetContext(ctx)
			require.Error(t, runRegister(cmd, nil))
			source := server.only()
			writeConfigFileFn = writeConfigFile

			onHost("host-b")
			require.NoError(t, runRegister(testCmd(), nil))
			conf, err := config.ReadServer(configPath)
			require.NoError(t, err)
			assert.NotEqual(t, source.id, conf.ID)
			assert.NotEqual(t, source.token, conf.Key)
			assert.Len(t, server.servers, 2)
			bound, err := binding(t, source.id)
			if name == "answer lost" {
				require.ErrorIs(t, err, identity.ErrNotBound)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, bound.RegisteredOn, "the configuration of the source can come back")
		})
	}
}

// onBareHost runs register on a host with a machine ID only.
func onBareHost(evidence identity.Evidence) {
	inContainer("", "machine")
	collect := collectFingerprintFn
	collectFingerprintFn = func(ctx context.Context, salt []byte, skipCloud bool) (identity.Fingerprint, error) {
		host, err := collect(ctx, salt, skipCloud)
		host.Firmware, host.Evidence = "", evidence
		return host, err
	}
}

func TestACopyWithoutAFirmwareIDNeverFinishesTheRegistration(t *testing.T) {
	source := identity.Evidence{BootID: "boot-1", Global: []string{"dc:a6:32:00:00:01"}}
	other := identity.Evidence{BootID: "boot-2", Global: []string{"dc:a6:32:00:00:02"}}
	for _, configured := range []bool{false, true} {
		t.Run(fmt.Sprintf("configured=%t", configured), func(t *testing.T) {
			server := newIdentityServer(t)
			started := startsAgent(t)
			start := startServiceFn
			startServiceFn = func() error { return errors.New("no service manager") }
			onBareHost(source)
			if !configured {
				writeConfigFileFn = func(*RegisterResponse) error { return errors.New("disk full") }
			}
			assert.Equal(t, configured, runRegister(testCmd(), nil) == nil)
			created := server.only()
			writeConfigFileFn, startServiceFn = writeConfigFile, start

			onBareHost(other)
			require.ErrorContains(t, runRegister(testCmd(), nil), "use --force to register this host as a new server")
			assert.Zero(t, *started)
			assert.Same(t, created, server.only())
			force = true
			require.NoError(t, runRegister(testCmd(), nil))
			assert.Len(t, server.servers, 2)
			conf, err := config.ReadServer(configPath)
			require.NoError(t, err)
			assert.NotEqual(t, created.id, conf.ID)
			assert.NotEqual(t, created.token, conf.Key)
		})
	}
}

// A container can have no address at all.
func TestAHostWithoutAFirmwareIDFinishesItsRegistration(t *testing.T) {
	server := newIdentityServer(t)
	onBareHost(identity.Evidence{BootID: "boot-1"})
	writeConfigFileFn = func(*RegisterResponse) error { return errors.New("disk full") }
	require.Error(t, runRegister(testCmd(), nil))
	created := server.only()
	writeConfigFileFn = writeConfigFile
	startServiceFn = func() error { return errors.New("no service manager") }
	require.NoError(t, runRegister(testCmd(), nil))
	started := startsAgent(t)
	require.NoError(t, runRegister(testCmd(), nil))
	assert.Same(t, created, server.only())
	assertProtected(t, created)
	assert.Equal(t, 1, *started)
}

// The configuration can be copied before the first start as well.
func TestACopyNeverStartsTheRegistrationOfItsSource(t *testing.T) {
	server := newIdentityServer(t)
	startServiceFn = func() error { return errors.New("no service manager") }
	require.NoError(t, runRegister(testCmd(), nil))
	source := server.only()
	started := startsAgent(t)

	onHost("host-b")
	require.ErrorContains(t, runRegister(testCmd(), nil), "use --force to register this host as a new server")
	assert.Zero(t, *started)
	force = true
	require.NoError(t, runRegister(testCmd(), nil))
	conf, err := config.ReadServer(configPath)
	require.NoError(t, err)
	assert.NotEqual(t, source.id, conf.ID)
	assert.NotEqual(t, source.token, conf.Key)
	assert.Equal(t, 1, *started)
	assert.Empty(t, server.deleted)
}

// A copy that gave the registration up can end with the configuration of its source.
func TestACopyNeverConnectsWithARegistrationItGaveUp(t *testing.T) {
	server := newIdentityServer(t)
	startServiceFn = func() error { return errors.New("no service manager") }
	require.NoError(t, runRegister(testCmd(), nil))
	source := server.only()
	copied, err := os.ReadFile(configPath)
	require.NoError(t, err)

	onHost("host-b")
	force = true
	server.answer = func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }
	require.ErrorContains(t, runRegister(testCmd(), nil), "status 403")
	kept, err := os.ReadFile(configPath)
	require.NoError(t, err)
	assert.Equal(t, copied, kept)
	bound, err := binding(t, source.id)
	require.NoError(t, err)
	assert.NotNil(t, bound.RegisteredOn, "the agent would connect without a check of the host")

	require.NoError(t, runRegister(testCmd(), nil))
	assert.Len(t, server.servers, 2)
	require.NoError(t, os.WriteFile(configPath, copied, 0o600))
	force = false
	require.ErrorContains(t, runRegister(testCmd(), nil), "already registered")
	bound, err = binding(t, source.id)
	require.NoError(t, err)
	assert.NotNil(t, bound.RegisteredOn)
}

// Alpacon can have deleted the server before its first connection.
func TestForceGivesUpAServerThatAlpaconRefuses(t *testing.T) {
	answer := func(status int, body string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { w.WriteHeader(status); _, _ = io.WriteString(w, body) }
	}
	for name, tc := range map[string]struct {
		answer func(http.ResponseWriter)
		gone   bool
	}{
		"401":               {answer(401, `{"code":"auth_authentication_failed"}`), true},
		"403":               {answer(403, `{"code":"agent_identity_retired"}`), true},
		"403 for this key":  {answer(403, `{"code":"agent_lease_required"}`), false},
		"403 unknown code":  {answer(403, `{"code":"something_new"}`), false},
		"401 unknown code":  {answer(401, `{"code":"something_new"}`), false},
		"403 blocked":       {answer(403, `{"code":"agent_clone_blocked"}`), true},
		"401 of a proxy":    {answer(401, "<h1>Unauthorized</h1>"), false},
		"403 of a proxy":    {answer(403, ""), false},
		"503":               {answer(503, `{"code":"unavailable"}`), false},
		"closed the socket": {drop, false},
	} {
		t.Run(name, func(t *testing.T) {
			server := newIdentityServer(t)
			startServiceFn = func() error { return errors.New("no service manager") }
			require.NoError(t, runRegister(testCmd(), nil))
			old := server.only()
			started := startsAgent(t)
			refuse := func() {
				server.refuse = func(w http.ResponseWriter) {
					server.refuse = nil
					tc.answer(w)
				}
			}
			refuse()
			next := map[bool]string{true: "use --force to register this host as a new server", false: "run the same command again later, or use --force to go on"}[tc.gone]
			require.ErrorContains(t, runRegister(testCmd(), nil), next)

			force = true
			refuse()
			text := outputOf(t, func() { require.NoError(t, runRegister(testCmd(), nil)) })
			conf, err := config.ReadServer(configPath)
			require.NoError(t, err)
			t.Logf("servers=%d still-old-id=%t", len(server.servers), conf.ID == old.id)
			assert.Equal(t, tc.gone, conf.ID != old.id)
			assert.Equal(t, !tc.gone, strings.Contains(text, "not clear whether Alpacon still has"), text)
			assert.Equal(t, 1, *started)
			if !tc.gone {
				assert.Same(t, old, server.only())
				assert.Len(t, server.bodies, 1)
				return
			}
			assert.Len(t, server.servers, 2)
			bound, err := binding(t, old.id)
			require.NoError(t, err)
			assert.NotNil(t, bound.RegisteredOn)
			assert.Contains(t, text, "Alpacon refuses")
			causes := "The old server was deleted, it is disabled, or it does not allow the IP address of this host. In the last two cases it still exists in Alpacon"
			assert.Equal(t, name == "401", strings.Contains(text, causes), text)
		})
	}
}

// A check that failed for a moment says nothing about the host.
func TestForceAfterAFailedCheckFinishesTheRegistration(t *testing.T) {
	for name, tc := range map[string]struct {
		host func()
		stop func()
	}{
		"never started": {func() {}, func() { startServiceFn = func() error { return errors.New("no service manager") } }},
		"interrupted after the configuration": {func() {}, func() {
			writeConfigFileFn = func(response *RegisterResponse) error {
				require.NoError(t, writeConfigFile(response))
				panic("killed")
			}
		}},
		"interrupted, machine ID only": {func() { onBareHost(identity.Evidence{BootID: "boot-1"}) }, func() {
			writeConfigFileFn = func(response *RegisterResponse) error {
				require.NoError(t, writeConfigFile(response))
				panic("killed")
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			server := newIdentityServer(t)
			tc.host()
			tc.stop()
			noRollback = true
			func() {
				defer func() { _ = recover() }()
				require.NoError(t, runRegister(testCmd(), nil))
			}()
			created := server.only()
			before, err := config.ReadServer(configPath)
			require.NoError(t, err)
			assert.Equal(t, created.id, before.ID)
			writeConfigFileFn, noRollback = writeConfigFile, false
			started := startsAgent(t)

			force = true
			server.refuse = func(w http.ResponseWriter) {
				server.refuse = nil
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			require.NoError(t, runRegister(testCmd(), nil))
			assert.Nil(t, server.refuse)
			assert.Same(t, created, server.only())
			assert.Len(t, server.bodies, 1, "a second registration was sent")
			assertProtected(t, created)
			assert.Equal(t, 1, *started)
			assert.Empty(t, server.deleted)
		})
	}
}

// redirectsTo puts a server that redirects every request in front of target.
func redirectsTo(t *testing.T, target string, code int) string {
	t.Helper()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target+r.URL.Path, code)
	}))
	t.Cleanup(front.Close)
	return front.URL
}

func TestAProtectedRegistrationNeedsTheFinalAddress(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusPermanentRedirect} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			server := newIdentityServer(t)
			final := serverURL
			serverURL = redirectsTo(t, final+"/chosen", code)
			server.prefix = "/chosen"
			err := runRegister(testCmd(), nil)
			require.ErrorContains(t, err, "--url "+final)
			assert.Contains(t, err.Error(), "status 401", "the token went to another address")
			assert.NotContains(t, err.Error(), "chosen")
			assert.Empty(t, server.servers)
			assert.Empty(t, server.challenges, "the question went to another address")
			assert.NoFileExists(t, configPath)
		})
	}
}

func TestAProtectedRegistrationNeedsTheFinalPath(t *testing.T) {
	server := newIdentityServer(t)
	server.prefix = "/chosen"
	err := runRegister(testCmd(), nil)
	require.ErrorContains(t, err, "another path on "+serverURL)
	assert.NotContains(t, err.Error(), "chosen")
	assert.Empty(t, server.servers)
	assert.Empty(t, server.challenges)
}

func TestARegistrationNeverLeavesTLS(t *testing.T) {
	reached := 0
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(RegisterResponse{ID: "new-id", Key: "key", Name: "test-server"})
	}))
	defer plain.Close()
	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			server := newIdentityServer(t)
			server.redirect = func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, plain.URL+"/chosen?by=target", code)
			}
			err := runRegister(testCmd(), nil)
			require.ErrorContains(t, err, plain.URL+", an address without TLS")
			assert.NotContains(t, err.Error(), "chosen")
			assert.NotContains(t, err.Error(), "--url")
			assert.Zero(t, reached)
			assert.NoFileExists(t, configPath)
		})
	}
}

func TestALaterRedirectNeverLeavesTLS(t *testing.T) {
	request := func(url string) *http.Request { return httptest.NewRequest(http.MethodGet, url, nil) }
	plain, secure := request("http://alpacon.example.com/"), request("https://alpacon.example.com/")
	require.NoError(t, staysOnTLS(secure, []*http.Request{plain}))
	require.ErrorContains(t, staysOnTLS(plain, []*http.Request{plain, secure}), "an address without TLS")
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTheTokenStaysWithTheEnteredAddress(t *testing.T) {
	const entered = "https://alpacon.example.com"
	for name, tc := range map[string]struct {
		from, to, token string
	}{
		"another port":  {entered, entered + ":8443", ""},
		"a subdomain":   {entered, "https://eu.alpacon.example.com", ""},
		"http to https": {"http://alpacon.example.com", entered, ""},
		"another path":  {entered, entered + "/chosen", "token"},
	} {
		t.Run(name, func(t *testing.T) {
			var sent []*http.Request
			client := &http.Client{CheckRedirect: staysOnTLS, Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				sent = append(sent, r)
				answer := httptest.NewRecorder()
				if len(sent) == 1 {
					http.Redirect(answer, r, tc.to+"/register/", http.StatusPermanentRedirect)
				}
				return answer.Result(), nil
			})}
			request, err := http.NewRequest(http.MethodPost, tc.from+"/register/", strings.NewReader("{}"))
			require.NoError(t, err)
			request.Header.Set("Authorization", "token")
			resp, err := client.Do(request)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Len(t, sent, 2)
			assert.Equal(t, "token", sent[0].Header.Get("Authorization"))
			assert.Equal(t, tc.token, sent[1].Header.Get("Authorization"))
		})
	}
}

func TestAnOrdinaryRegistrationNamesTheAddressBehindARedirect(t *testing.T) {
	register := func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/challenge/") {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"code":"auth_not_authenticated"}`)
			return
		}
		mockRegisterServer("new-id", nil)(w, r)
	}
	for name, start := range map[string]func(http.Handler) *httptest.Server{
		"another port": httptest.NewServer, "http to https": httptest.NewTLSServer,
	} {
		t.Run(name, func(t *testing.T) {
			withRecoveryTestEnv(t, nil)
			final := start(http.HandlerFunc(register))
			defer final.Close()
			sslVerify = false
			serverURL = redirectsTo(t, final.URL, http.StatusPermanentRedirect)
			require.ErrorContains(t, runRegister(testCmd(), nil), "run the command again with --url "+final.URL)
			assert.NoFileExists(t, configPath)

			serverURL = final.URL
			require.NoError(t, runRegister(testCmd(), nil))
		})
	}
	t.Run("another path", func(t *testing.T) {
		withRecoveryTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.URL.Path, "/chosen/") {
				http.Redirect(w, r, "/chosen"+r.URL.Path, http.StatusPermanentRedirect)
				return
			}
			register(w, r)
		})
		require.NoError(t, runRegister(testCmd(), nil))
		conf, err := config.ReadServer(configPath)
		require.NoError(t, err)
		assert.Equal(t, "new-id", conf.ID)
		assert.Equal(t, serverURL, conf.URL)
	})
}

// Such a host would never be allowed to connect.
func TestAHostThatCannotRecognizeItselfIsNotRegistered(t *testing.T) {
	server := newIdentityServer(t)
	for _, evidence := range []identity.Evidence{{}, {Local: []string{"02:42:ac:11:00:02"}}} {
		onBareHost(evidence)
		err := runRegister(testCmd(), nil)
		require.ErrorContains(t, err, "/proc/sys/kernel/random/boot_id")
		require.ErrorContains(t, err, "globally administered")
	}
	assert.Empty(t, server.bodies)
	assert.NoFileExists(t, configPath)
	onBareHost(identity.Evidence{Global: []string{"dc:a6:32:00:00:01"}})
	require.NoError(t, runRegister(testCmd(), nil))
}

func TestAnUnrecognizedHostIsNotRegistered(t *testing.T) {
	server := newIdentityServer(t)
	collectFingerprintFn = func(context.Context, []byte, bool) (identity.Fingerprint, error) {
		return identity.Fingerprint{Version: 1, Platform: "linux", MAC: "bWFj"}, nil
	}
	require.ErrorContains(t, runRegister(testCmd(), nil), "machine ID")
	assert.Empty(t, server.bodies)
}

func TestForceReplacesAProtectedServerAndKeepsItInTheConsole(t *testing.T) {
	server := newIdentityServer(t)
	started := startsAgent(t)
	require.NoError(t, runRegister(testCmd(), nil))
	first := server.only()

	// The agent runs, so it holds the store until register stops it.
	path, _ := identityPathFn()
	running, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	stops := 0
	stopServiceFn = func() error {
		stops++
		if running != nil {
			require.NoError(t, running.Close())
			running = nil
		}
		return nil
	}
	force = true
	server.answer = func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }
	require.Error(t, runRegister(testCmd(), nil))
	assertProtected(t, first)
	assert.Equal(t, 2, *started, "the agent that was stopped runs again")

	require.NoError(t, runRegister(testCmd(), nil))
	assert.Equal(t, 3, *started)
	assert.GreaterOrEqual(t, stops, 2)
	assert.Len(t, server.servers, 2)
	conf, err := config.ReadServer(configPath)
	require.NoError(t, err)
	assert.NotEqual(t, first.id, conf.ID)
	assert.Empty(t, server.deleted, "the previous server may still run somewhere")
}

// The credential of the previous server can come from a copied disk.
func TestForceKeepsAnUnprotectedPreviousServer(t *testing.T) {
	server := newIdentityServer(t)
	writeConf(t, configPath, serverURL, "old-id", "old-key")
	force = true
	require.NoError(t, runRegister(testCmd(), nil))
	assertProtected(t, server.only())
	assert.Empty(t, server.deleted)
}

func TestARunningAgentThatStaysBlocksTheRegistration(t *testing.T) {
	server := newIdentityServer(t)
	path, _ := identityPathFn()
	running, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	defer func() { require.NoError(t, running.Close()) }()
	require.ErrorContains(t, runRegister(testCmd(), nil), "still running")
	assert.Empty(t, server.bodies)
}

func TestAProtectedServerIsNotReplacedByAnUnprotectedOne(t *testing.T) {
	server := newIdentityServer(t)
	startsAgent(t)
	require.NoError(t, runRegister(testCmd(), nil))
	server.refuse = func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }
	force = true
	require.ErrorContains(t, runRegister(testCmd(), nil), "does not offer that now")
	assertProtected(t, server.only())
	assert.Len(t, server.bodies, 1)

	// Another workspace without the feature is a normal move, but the server of
	// the first one is not touched.
	var deleted []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/challenge/") {
			http.NotFound(w, r)
			return
		}
		mockRegisterServer("other-id", &deleted)(w, r)
	}))
	defer other.Close()
	serverURL = other.URL
	require.NoError(t, runRegister(testCmd(), nil))
	assert.Empty(t, deleted)
	assert.Empty(t, server.deleted)
}

func TestAnUnfinishedRegistrationIsNotReplacedByAnUnprotectedOne(t *testing.T) {
	server := newIdentityServer(t)
	writeConfigFileFn = func(*RegisterResponse) error { return errors.New("disk full") }
	require.Error(t, runRegister(testCmd(), nil))
	server.refuse = func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }
	writeConfigFileFn = writeConfigFile
	require.ErrorContains(t, runRegister(testCmd(), nil), "not finished")
	assert.Len(t, server.bodies, 1)
}

func TestUnregisterForgetsAServerThatNeverStarted(t *testing.T) {
	server := newIdentityServer(t)
	require.NoError(t, runRegister(testCmd(), nil))
	first := server.only()
	require.NoError(t, runUnregister(testCmd(), nil))
	require.NoError(t, runRegister(testCmd(), nil))
	assert.Len(t, server.servers, 2)
	conf, err := config.ReadServer(configPath)
	require.NoError(t, err)
	assert.NotEqual(t, first.id, conf.ID)
}

func TestShowCodeWithNothingToCompare(t *testing.T) {
	server := newIdentityServer(t)
	previous := effectiveUID
	t.Cleanup(func() { effectiveUID = previous })
	show := func() (string, error) {
		var out strings.Builder
		err := showCode(t.Context(), &out)
		return out.String(), err
	}
	effectiveUID = func() int { return 1000 }
	_, err := show()
	require.ErrorContains(t, err, "only root")
	effectiveUID = func() int { return 0 }
	text, err := show()
	require.NoError(t, err)
	assert.Contains(t, text, "not registered")
	writeConf(t, configPath, serverURL, "old-id", "old-key")
	text, err = show()
	require.NoError(t, err)
	assert.Contains(t, text, "without an installation key")

	require.NoError(t, os.Remove(configPath))
	require.NoError(t, runRegister(testCmd(), nil))
	text, err = show()
	require.NoError(t, err)
	assert.Contains(t, text, "no open claim")
	assert.Contains(t, text, server.only().key)
	assert.NotContains(t, text, server.only().token)
	host, err := os.Hostname()
	require.NoError(t, err)
	assert.Contains(t, text, "This host is "+host+", with the IP address 127.0.0.1.")
	assert.Contains(t, text, "This host asked for the name test-server, and Alpacon can have added characters to it.")
}

func TestShowCodeOfAPendingClaim(t *testing.T) {
	server := newIdentityServer(t)
	previous := effectiveUID
	t.Cleanup(func() { effectiveUID = previous })
	effectiveUID = func() int { return 0 }
	require.NoError(t, runRegister(testCmd(), nil))
	id := server.only().id
	path, err := identityPathFn()
	require.NoError(t, err)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }() // the agent keeps running
	candidate, err := store.ProposeCandidate(t.Context(), id, uuid.NewString())
	require.NoError(t, err)
	claim := uuid.NewString()
	require.NoError(t, store.SetCase(t.Context(), id, claim))

	status, state := http.StatusOK, "pending"
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, candidate.PublicKey, r.Header.Get("Alpacon-Identity-Key"))
		assert.Empty(t, r.Header.Get("Authorization"))
		if strings.HasSuffix(r.URL.Path, "/challenge/") {
			nonce := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"protocol": 1, "workspace_id": testWorkspace, "salt": nonce, "challenge_id": uuid.NewString(), "nonce": nonce,
			})
			return
		}
		assert.Equal(t, "/api/servers/agent-identity/claims/"+claim+"/status/", r.URL.Path)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"state": state})
	}))
	defer console.Close()
	writeConf(t, configPath, console.URL, id, "secret")
	show := func() (string, error) {
		var out strings.Builder
		err := showCode(t.Context(), &out)
		return out.String(), err
	}
	text, err := show()
	require.NoError(t, err)
	assert.Regexp(t, `^Code: ([A-Z2-7]{5}-){4}[A-Z2-7]{6}\n`, text)
	assert.Contains(t, text, candidate.PublicKey)
	assert.Contains(t, text, "with the IP address 127.0.0.1.")
	state = "blocked"
	text, err = show()
	require.NoError(t, err)
	assert.Contains(t, text, "already decided")
	status = http.StatusServiceUnavailable
	text, err = show()
	require.ErrorContains(t, err, candidate.PublicKey)
	assert.Empty(t, text)
}
