package primary

import (
	"context"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodeVector(t *testing.T) {
	data, err := os.ReadFile("testdata/verification_code.json")
	require.NoError(t, err)
	var vector struct {
		Raw     string `json:"raw_hex"`
		Display string `json:"display"`
		Digest  string `json:"code_digest"`
	}
	require.NoError(t, json.Unmarshal(data, &vector))
	raw, err := hex.DecodeString(vector.Raw)
	require.NoError(t, err)
	assert.Equal(t, vector.Display, formatCode(raw))
	assert.Equal(t, vector.Digest, codeDigest(raw))
}

func TestACodeIsShownOnlyAfterItWasAccepted(t *testing.T) {
	path, owner := newInstallation(t)
	store, err := identity.OpenAt(t.Context(), path)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, store.Close()) })
	candidate, err := store.ProposeCandidate(t.Context(), testServer, uuid.NewString())
	require.NoError(t, err)
	view, err := identity.OpenView(path) // the agent keeps the store open
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, view.Close()) })
	binding, err := view.Binding(t.Context(), testServer)
	require.NoError(t, err)

	fingerprint := func(context.Context, []byte, bool) (identity.Fingerprint, error) {
		return identity.Fingerprint{Version: 1, Platform: "linux"}, nil
	}
	claimID := uuid.NewString()
	for name, tc := range map[string]struct {
		known bool // whether the installation saved its claim
		claim testClaim
		want  Claim
		coded bool
		err   error
	}{
		"pending":            {true, testClaim{state: "pending"}, Claim{State: "pending"}, true, nil},
		"found by its key":   {false, testClaim{state: "pending"}, Claim{State: "pending"}, true, nil},
		"no code accepted":   {true, testClaim{state: "pending", noCode: true}, Claim{State: "pending"}, false, nil},
		"shared key":         {true, testClaim{state: "pending", conflict: true}, Claim{State: "pending"}, false, nil},
		"decided":            {true, testClaim{state: "ready", target: testTarget}, Claim{State: "ready"}, false, nil},
		"blocked":            {false, testClaim{state: "blocked"}, Claim{State: "blocked"}, false, nil},
		"unknown":            {true, testClaim{refusals: []testRefusal{{status: http.StatusNotFound, code: "api_not_found"}}}, Claim{}, false, ErrNoClaim},
		"not found by proxy": {true, testClaim{refusals: []testRefusal{{status: http.StatusNotFound}}}, Claim{}, false, errors.New("refused")},
		"server unavailable": {true, testClaim{state: "pending", refusals: []testRefusal{{status: http.StatusServiceUnavailable}}}, Claim{}, false, errors.New("refused")},
	} {
		t.Run(name, func(t *testing.T) {
			alpacon := newTestAlpacon(t, owner)
			claim := tc.claim
			claim.id = claimID
			alpacon.claims[candidate.PublicKey] = &claim
			binding := binding
			if tc.known {
				binding.CaseID = claimID
			}
			runtime := New(Config{Client: http.DefaultClient, ServerURL: alpacon.url, ServerID: testServer, Fingerprint: fingerprint})
			got, err := runtime.PublishCode(t.Context(), binding, *binding.Candidate)
			code := got.Code
			got.Code = ""
			assert.Equal(t, tc.want, got)
			if tc.err != nil {
				require.Error(t, err)
				assert.Equal(t, errors.Is(tc.err, ErrNoClaim), errors.Is(err, ErrNoClaim))
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.coded, code != "")
			if tc.coded {
				assert.Regexp(t, `^([A-Z2-7]{5}-){4}[A-Z2-7]{6}$`, code)
				raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(code, "-", ""))
				require.NoError(t, err)
				assert.Equal(t, claim.digest, codeDigest(raw))
			}
		})
	}
}
