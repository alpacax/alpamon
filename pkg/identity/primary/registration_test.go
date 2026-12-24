package primary

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
		"many invalid fields":        {[]answer{{status: 400, body: `{"code":"clone_invalid_request","field_errors":{"tags":["` + strings.Repeat("x", 2000) + `"]}}`}}, false, 1, 400, true, "registration failed (status 400)"},
		"no code, not allowed":       {[]answer{{status: 403, body: "<h1>Forbidden</h1>"}}, false, 1, 403, false, "registration failed (status 403)"},
		"no code, invalid":           {[]answer{{status: 400, body: `{"message":"bad request"}`}}, false, 1, 400, false, "registration failed (status 400)"},
		"unknown code, not allowed":  {[]answer{refused(403, "refused_by_filter")}, false, 1, 403, false, "registration failed (status 403)"},
		"unknown code, invalid":      {[]answer{refused(400, "refused_by_filter")}, false, 1, 400, false, "registration failed (status 400)"},
		"code of another status":     {[]answer{refused(400, "permission_denied")}, false, 1, 400, false, "registration failed (status 400)"},
		"key in use":                 {[]answer{refused(409, "clone_identity_changed")}, false, 1, 409, false, "registration failed (status 409)"},
		"plan limit":                 {[]answer{refused(402, "server_limit_exceeded")}, false, 1, 402, false, "registration failed (status 402)"},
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
			workspace := &Workspace{ID: testWorkspace, Salt: make([]byte, 32)}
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
	workspace := &Workspace{ID: testWorkspace, Salt: make([]byte, 32)}
	_, err = server.registrar().Register(t.Context(), store, workspace, attempt, false)
	require.ErrorContains(t, err, "another workspace")
	assert.Empty(t, server.sent)
}

// The token goes only to the address that the operator entered.
func TestARedirectNeverLeavesTheEnteredAddress(t *testing.T) {
	reached := 0
	final := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		_, _ = io.WriteString(w, issuedChallenge(testWorkspace))
	})
	plain, secure := httptest.NewServer(final), httptest.NewTLSServer(final)
	defer plain.Close()
	defer secure.Close()
	client := &http.Client{Transport: secure.Client().Transport}
	for name, tc := range map[string]struct {
		tls    bool
		target string
	}{
		"to TLS":                {false, secure.URL},
		"to another TLS server": {true, secure.URL},
		"away from TLS":         {true, plain.URL},
	} {
		for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			t.Run(fmt.Sprintf("%s with %d", name, code), func(t *testing.T) {
				reached = 0
				from := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if !strings.HasPrefix(r.URL.Path, "/moved") {
						http.Redirect(w, r, "/moved"+r.URL.Path, http.StatusTemporaryRedirect)
						return
					}
					http.Redirect(w, r, tc.target+strings.TrimPrefix(r.URL.Path, "/moved"), code)
				}))
				if tc.tls {
					from.TLS = secure.TLS.Clone()
					from.StartTLS()
				} else {
					from.Start()
				}
				defer from.Close()
				workspace, answered, err := (&Registrar{Client: client, ServerURL: from.URL, Authorization: `token="t"`}).Workspace(t.Context())
				require.NoError(t, err)
				assert.Nil(t, workspace)
				assert.False(t, answered)
				assert.Zero(t, reached, "the challenge went to another address")
			})
		}
	}

	reached = 0
	moved := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/alpacon") {
			final(w, r)
			return
		}
		http.Redirect(w, r, "/alpacon"+r.URL.Path, http.StatusPermanentRedirect)
	}))
	defer moved.Close()
	workspace, answered, err := (&Registrar{Client: client, ServerURL: moved.URL}).Workspace(t.Context())
	require.NoError(t, err)
	assert.Nil(t, workspace)
	assert.False(t, answered)
	assert.Zero(t, reached, "the challenge went to another path")
}

func TestARedirectedAttemptNamesOnlyTheAddress(t *testing.T) {
	for target, want := range map[string]string{
		"https://other.example.com:8443/chosen?by=target": "--url https://other.example.com:8443",
		"http://alpacon.example.com/chosen":               "http://alpacon.example.com, an address without TLS, and that is refused",
		"/chosen":                                         "another path on https://alpacon.example.com;",
		"https://a;chosen$IFS$9by/target":                 "to an address that is not valid",
		"":                                                "the server redirected the request",
	} {
		redirect := answer{status: 307, body: `<a href="` + target + `">`, header: http.Header{}}
		if target != "" {
			redirect.header.Set("Location", target)
		}
		for step, server := range map[string]*scriptedServer{
			"challenge": {challenges: []answer{redirect}},
			"attempt":   {challenges: []answer{{status: 200}}, registers: []answer{redirect}},
		} {
			t.Run(step+" to "+target, func(t *testing.T) {
				store, err := identity.OpenAt(t.Context(), filepath.Join(t.TempDir(), "alpamon.db"))
				require.NoError(t, err)
				defer func() { assert.NoError(t, store.Close()) }()
				attempt, err := store.NewRegistration(t.Context())
				require.NoError(t, err)
				attempt, err = store.SealRegistration(t.Context(), attempt.ID, identity.Registration{
					Name: "web-1", Platform: "debian", Fingerprint: identity.Fingerprint{Version: 1, Platform: "linux"}, WorkspaceID: testWorkspace,
				})
				require.NoError(t, err)
				_, err = server.registrar().Register(t.Context(), store, &Workspace{ID: testWorkspace, Salt: make([]byte, 32)}, attempt, false)
				require.ErrorContains(t, err, "registration failed (status 307): ")
				require.ErrorContains(t, err, want)
				assert.NotContains(t, err.Error(), "chosen")
				assert.Len(t, server.sent, map[string]int{"challenge": 0, "attempt": 1}[step])
			})
		}
	}
}

func TestSameOrigin(t *testing.T) {
	for other, want := range map[string]bool{
		"https://alpacon.example.com":       true,
		"HTTPS://Alpacon.Example.com:443/a": true,
		"http://alpacon.example.com":        false,
		"http://alpacon.example.com:443":    false,
		"https://alpacon.example.com:8443":  false,
		"https://www.alpacon.example.com":   false,
		"https://alpacon.example.com.test":  false,
	} {
		a, err := url.Parse("https://alpacon.example.com/")
		require.NoError(t, err)
		b, err := url.Parse(other)
		require.NoError(t, err)
		assert.Equal(t, want, SameOrigin(a, b), other)
		assert.Equal(t, want, SameOrigin(b, a), other)
	}
}
