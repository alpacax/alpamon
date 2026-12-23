package primary

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testRegistered = `{"id":"` + testTarget + `","name":"web-1","identity_protocol":1,"registration_result":"created"}`

type answer struct {
	status int
	body   string
	header http.Header
	err    error
}

// scriptedServer answers each path with its next answer, and the last one stays.
type scriptedServer struct {
	challenges, registers []answer
	sent                  []*http.Request
	bodies                [][]byte
}

func (s *scriptedServer) RoundTrip(r *http.Request) (*http.Response, error) {
	list := &s.registers
	if r.URL.Path == challengePath {
		list = &s.challenges
	} else {
		body, _ := io.ReadAll(r.Body)
		s.sent, s.bodies = append(s.sent, r), append(s.bodies, body)
	}
	next := (*list)[0]
	if len(*list) > 1 {
		*list = (*list)[1:]
	}
	if next.err != nil {
		return nil, next.err
	}
	header := next.header
	if header == nil {
		header = http.Header{}
	}
	body := next.body
	if body == "" && next.status == http.StatusOK {
		body = issuedChallenge(testWorkspace)
	}
	return &http.Response{StatusCode: next.status, Header: header, Body: io.NopCloser(bytes.NewReader([]byte(body))), Request: r}, nil
}

func issuedChallenge(workspace string) string {
	data, _ := json.Marshal(map[string]any{
		"protocol": 1, "workspace_id": workspace, "salt": base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		"challenge_id": uuid.NewString(), "nonce": random32(base64.RawURLEncoding), "expires_at": "2026-12-23T00:00:00Z",
	})
	return string(data)
}

func (s *scriptedServer) registrar() *Registrar {
	return &Registrar{Client: &http.Client{Transport: s, Timeout: 30 * time.Second}, ServerURL: "https://alpacon.example.com", Authorization: `token="t"`}
}

// Only a 404 of Alpacon itself means that a workspace has no protected registration.
// Without its error code it can come from a proxy or from an older server.
func TestOnlyAClear404MeansNoProtection(t *testing.T) {
	refused := func(status int, body string) answer { return answer{status: status, body: body} }
	for name, tc := range map[string]struct {
		answers []answer
		found   bool
		unclear bool
		message string
		took    [2]time.Duration
	}{
		"offered":                     {[]answer{{status: 200}}, true, false, "", [2]time.Duration{}},
		"no such route":               {[]answer{refused(404, "<h1>Not Found</h1>")}, false, true, "", [2]time.Duration{}},
		"not offered":                 {[]answer{refused(404, `{"code":"api_not_found"}`)}, false, false, "", [2]time.Duration{}},
		"another code":                {[]answer{refused(404, `{"code":"no_route"}`)}, false, true, "", [2]time.Duration{}},
		"blocked by a proxy":          {[]answer{refused(403, "<h1>Forbidden</h1>")}, false, true, "", [2]time.Duration{}},
		"method blocked by a proxy":   {[]answer{refused(405, "")}, false, true, "", [2]time.Duration{}},
		"wrong token":                 {[]answer{refused(401, `{"code":"auth_authentication_failed"}`)}, false, false, `registration failed (status 401): {"code":"auth_authentication_failed"}`, [2]time.Duration{}},
		"token without the scope":     {[]answer{refused(403, `{"code":"permission_denied"}`)}, false, false, `registration failed (status 403): {"code":"permission_denied"}`, [2]time.Duration{}},
		"unavailable, then offered":   {[]answer{refused(503, ""), {err: errors.New("reset")}, {status: 200}}, true, false, "", [2]time.Duration{2 * time.Second, 10 * time.Second}},
		"unavailable, then 404":       {[]answer{refused(503, ""), refused(404, `{"code":"api_not_found"}`)}, false, false, "", [2]time.Duration{time.Second, 2 * time.Second}},
		"unavailable":                 {[]answer{refused(503, "")}, false, false, "no clear answer", [2]time.Duration{40 * time.Second, time.Minute}},
		"unreachable":                 {[]answer{{err: errors.New("refused")}}, false, false, "no clear answer", [2]time.Duration{40 * time.Second, time.Minute}},
		"no answer":                   {[]answer{{err: context.DeadlineExceeded}}, false, false, "no clear answer", [2]time.Duration{40 * time.Second, time.Minute}},
		"an empty answer":             {[]answer{refused(204, "")}, false, false, "no clear answer", [2]time.Duration{40 * time.Second, time.Minute}},
		"an answer from another page": {[]answer{refused(200, "<html>")}, false, false, "no clear answer", [2]time.Duration{40 * time.Second, time.Minute}},
		"busy, then offered": {
			[]answer{{status: 429, header: http.Header{"Retry-After": {"90"}}}, {status: 200}}, true, false, "", [2]time.Duration{90 * time.Second, 92 * time.Second},
		},
		"always busy": {
			[]answer{{status: 429, header: http.Header{"Retry-After": {"60"}}}}, false, false, "no clear answer", [2]time.Duration{8 * time.Minute, 10 * time.Minute},
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &scriptedServer{challenges: tc.answers}
				start := time.Now()
				workspace, answered, err := server.registrar().Workspace(t.Context())
				took := time.Since(start)
				assert.GreaterOrEqual(t, took, tc.took[0])
				assert.LessOrEqual(t, took, tc.took[1])
				if tc.message != "" {
					require.ErrorContains(t, err, tc.message)
					return
				}
				require.NoError(t, err)
				require.Equal(t, tc.found, workspace != nil)
				assert.Equal(t, !tc.unclear, answered)
				if tc.found {
					assert.Equal(t, testWorkspace, workspace.ID)
					assert.Equal(t, "https://alpacon.example.com", workspace.origin)
				}
			})
		})
	}
}

func TestAnAttemptIsSentUntilTheAnswerIsClear(t *testing.T) {
	created := answer{status: 201, body: testRegistered}
	refused := func(status int, code string) answer { return answer{status: status, body: `{"code":"` + code + `"}`} }
	for name, tc := range map[string]struct {
		answers []answer
		earlier bool // whether an earlier run may have sent it
		sent    int
		status  int // of the refusal
		ended   bool
		message string
	}{
		"created":                    {[]answer{created}, false, 1, 0, false, ""},
		"renewed":                    {[]answer{{status: 201, body: `{"id":"` + testTarget + `","name":"web-1","identity_protocol":1,"registration_result":"renewed"}`}}, false, 1, 0, false, ""},
		"lost answer":                {[]answer{{err: errors.New("reset")}, created}, false, 2, 0, false, ""},
		"used challenge":             {[]answer{refused(401, "auth_authentication_failed"), created}, false, 2, 0, false, ""},
		"server error":               {[]answer{refused(500, ""), refused(503, ""), created}, false, 3, 0, false, ""},
		"unreadable answer":          {[]answer{{status: 201, body: `{"id":"x"}`}, {status: 201, body: `{"id":"` + testTarget + `","key":"k","name":"web-1"}`}, created}, false, 3, 0, false, ""},
		"invalid":                    {[]answer{refused(400, "clone_invalid_request")}, false, 1, 400, true, "registration failed (status 400)"},
		"not allowed":                {[]answer{refused(403, "permission_denied")}, false, 1, 403, true, "registration failed (status 403)"},
		"tags missing":               {[]answer{refused(409, "server_tags_required_policy_key_missing")}, false, 1, 409, true, "registration failed (status 409)"},
		"key in use":                 {[]answer{refused(409, "clone_identity_changed")}, false, 1, 409, false, "registration failed (status 409)"},
		"plan limit":                 {[]answer{refused(402, "plan_limit")}, false, 1, 402, false, "registration failed (status 402)"},
		"redirected with the secret": {[]answer{{status: 307, header: http.Header{"Location": {"https://other.example.com/"}}}}, false, 1, 307, false, "registration failed (status 307)"},
		"no answer, then invalid":    {[]answer{{err: errors.New("reset")}, refused(400, "clone_invalid_request")}, false, 2, 400, false, "registration failed (status 400)"},
		"error, then not allowed":    {[]answer{refused(502, ""), refused(403, "permission_denied")}, false, 2, 403, false, "registration failed (status 403)"},
		"unreadable, then no tags":   {[]answer{{status: 201, body: "{"}, refused(409, "server_tags_required_policy_key_missing")}, false, 2, 409, false, "registration failed (status 409)"},
		"used challenge, then not":   {[]answer{refused(401, ""), refused(403, "permission_denied")}, false, 2, 403, true, "registration failed (status 403)"},
		"an earlier run, then not":   {[]answer{refused(403, "permission_denied")}, true, 1, 403, false, "registration failed (status 403)"},
	} {
		t.Run(name, func(t *testing.T) {
			store, err := identity.OpenAt(t.Context(), filepath.Join(t.TempDir(), "alpamon.db"))
			require.NoError(t, err)
			defer func() { assert.NoError(t, store.Close()) }()
			attempt, err := store.NewRegistration(t.Context())
			require.NoError(t, err)
			attempt, err = store.SealRegistration(t.Context(), attempt.ID, identity.Registration{
				Name: "web-1", Platform: "debian", Fingerprint: identity.Fingerprint{Version: 1, Platform: "linux"}, WorkspaceID: testWorkspace,
			})
			require.NoError(t, err)
			body, err := store.RegistrationBody(t.Context(), attempt.ID)
			require.NoError(t, err)
			server := &scriptedServer{challenges: []answer{{status: 200}}, registers: tc.answers}
			workspace := &Workspace{ID: testWorkspace, Salt: make([]byte, 32), origin: "https://alpacon.example.com"}
			result, err := server.registrar().Register(t.Context(), store, workspace, attempt, tc.earlier)
			require.Len(t, server.sent, tc.sent)
			seen := map[string]bool{}
			for i, request := range server.sent {
				assert.Equal(t, body, server.bodies[i], "each try sends the same bytes")
				assert.Equal(t, `token="t"`, request.Header.Get("Authorization"))
				assert.Equal(t, attempt.PublicKey, request.Header.Get(agentlease.KeyHeader))
				assert.False(t, seen[request.Header.Get(agentlease.ChallengeHeader)], "a challenge was used twice")
				seen[request.Header.Get(agentlease.ChallengeHeader)] = true
				assert.Empty(t, request.Header.Get(agentlease.FingerprintHeader))
			}
			if tc.status == 0 {
				require.NoError(t, err)
				assert.Equal(t, Registered{ID: testTarget, Name: "web-1"}, result)
				return
			}
			require.ErrorContains(t, err, tc.message)
			refusal, ok := errors.AsType[*RefusedError](err)
			require.True(t, ok)
			assert.Equal(t, tc.status, refusal.StatusCode)
			assert.Equal(t, tc.ended, refusal.Ended)
			unsure := strings.Contains(name, ", then") && !tc.ended
			assert.Equal(t, unsure, refusal.Unsure)
		})
	}
}

func TestARegistrationStaysWithItsWorkspace(t *testing.T) {
	store, err := identity.OpenAt(t.Context(), filepath.Join(t.TempDir(), "alpamon.db"))
	require.NoError(t, err)
	defer func() { assert.NoError(t, store.Close()) }()
	attempt, err := store.NewRegistration(t.Context())
	require.NoError(t, err)
	attempt, err = store.SealRegistration(t.Context(), attempt.ID, identity.Registration{
		Name: "web-1", Platform: "debian", Fingerprint: identity.Fingerprint{Version: 1, Platform: "linux"}, WorkspaceID: testWorkspace,
	})
	require.NoError(t, err)
	server := &scriptedServer{challenges: []answer{{status: 200, body: issuedChallenge(testTarget)}}, registers: []answer{{status: 201, body: testRegistered}}}
	workspace := &Workspace{ID: testWorkspace, Salt: make([]byte, 32), origin: "https://alpacon.example.com"}
	_, err = server.registrar().Register(t.Context(), store, workspace, attempt, false)
	require.ErrorContains(t, err, "another workspace")
	assert.Empty(t, server.sent)
}

func TestARedirectNeverLeavesTLS(t *testing.T) {
	final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		_, _ = io.WriteString(w, issuedChallenge(testWorkspace))
	})
	plain, secure := httptest.NewServer(final), httptest.NewTLSServer(final)
	defer plain.Close()
	defer secure.Close()
	redirect := func(target string, code int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target+r.URL.Path, code) })
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: secure.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}}}

	from := httptest.NewServer(redirect(secure.URL, http.StatusPermanentRedirect))
	defer from.Close()
	workspace, _, err := (&Registrar{Client: client, ServerURL: from.URL}).Workspace(t.Context())
	require.NoError(t, err)
	assert.Equal(t, secure.URL, workspace.origin, "the registration goes straight to the final server")

	down := httptest.NewUnstartedServer(redirect(plain.URL, http.StatusPermanentRedirect))
	down.TLS = secure.TLS
	down.StartTLS()
	defer down.Close()
	_, _, err = (&Registrar{Client: client, ServerURL: down.URL}).Workspace(t.Context())
	require.ErrorContains(t, err, "without TLS")
}
