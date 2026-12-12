package signing

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/protocol"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const exactPlanFixture = `{"allow_sh":false,"command_id":"c1","data":"","enrollment_id":"e1","env":{},"expires_at":1800000300,"format":"plan_step_signature_v1","groupname":"ops","issued_at":1800000000,"key_id":"k1","line":"uptime","nonce":"AAECAwQFBgcICQoLDA0ODw","plan_digest":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","previous_nonce":"","requester_id":"r1","server_id":"s1","shell":"system","signer_environment":"prod","step_index":0,"username":"operator","work_session_expires_at":1800000600,"work_session_id":"ws1","work_session_revision":"7","workspace_id":"w1"}`

func verifyPlanFixture(t *testing.T, raw string) (*PlanStepGrant, error) {
	t.Helper()
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	payload, err := json.Marshal(map[string]string{
		"query":     "plan_step",
		"grant":     base64.StdEncoding.EncodeToString([]byte(raw)),
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(raw))),
		"key_id":    "k1",
	})
	require.NoError(t, err)
	return VerifyPlanStep(payload, "s1", "prod", func(kid string) (ed25519.PublicKey, error) {
		assert.Equal(t, "k1", kid)
		return private.Public().(ed25519.PublicKey), nil
	})
}

func TestVerifyPlanStepCanonicalGrant(t *testing.T) {
	grant, err := verifyPlanFixture(t, exactPlanFixture)
	require.NoError(t, err)
	assert.Equal(t, "uptime", grant.Line)
	assert.False(t, grant.AllowSh)

	raw := strings.Replace(exactPlanFixture, `"step_index":0`, `"step_index":9007199254740992`, 1)
	grant, err = verifyPlanFixture(t, raw)
	require.NoError(t, err)
	assert.EqualValues(t, 1<<53, grant.StepIndex)

	raw = strings.Replace(exactPlanFixture, "uptime", "literal \\\\u2028 and raw \u2028\u2029", 1)
	grant, err = verifyPlanFixture(t, raw)
	require.NoError(t, err)
	assert.Equal(t, "literal \\u2028 and raw \u2028\u2029", grant.Line)
}

func TestVerifyPlanStepRejectsSignedMalformedGrant(t *testing.T) {
	for _, tc := range []struct{ name, original, replacement string }{
		{"duplicate decoded key", `"env":{}`, `"env":{},"\u0065nv":{}`},
		{"duplicate environment key", `"env":{}`, `"env":{"a":"b","\u0061":"c"}`},
		{"unknown key", `"env":{}`, `"env":{},"extra":""`},
		{"missing key", `"env":{},`, ""},
		{"trailing object", `"w1"}`, `"w1"}{}`},
		{"invalid UTF-8", "uptime", "\xff"},
		{"lone surrogate", "uptime", `\ud800`},
		{"alternate escape", "uptime", `\u0075ptime`},
		{"wrong type", `"allow_sh":false`, `"allow_sh":"false"`},
		{"null", `"allow_sh":false`, `"allow_sh":null`},
		{"fraction", `"step_index":0`, `"step_index":0.0`},
		{"exponent", `"step_index":0`, `"step_index":0e0`},
		{"leading zero", `"step_index":0`, `"step_index":00`},
		{"overflow", `"step_index":0`, `"step_index":9007199254740993`},
		{"nonce padding", "AAECAwQFBgcICQoLDA0ODw", "AAECAwQFBgcICQoLDA0ODw=="},
		{"nonce unused bits", "AAECAwQFBgcICQoLDA0ODw", "AAECAwQFBgcICQoLDA0ODx"},
		{"nonce wrong length", "AAECAwQFBgcICQoLDA0ODw", "AAECAwQFBgcICQoLDA0O"},
		{"wrong key ID", `"key_id":"k1"`, `"key_id":"k2"`},
		{"wrong target", `"server_id":"s1"`, `"server_id":"s2"`},
		{"wrong environment", `"signer_environment":"prod"`, `"signer_environment":"test"`},
		{"internal shell", `"shell":"system"`, `"shell":"internal"`},
		{"exec shell", `"shell":"system"`, `"shell":"exec"`},
		{"unknown shell", `"shell":"system"`, `"shell":"other"`},
		{"path-only system operand", "uptime", "/tmp/script"},
		{"direct command chain", "uptime", "uptime && uptime"},
		{"lifetime over 300 seconds", "1800000300", "1800000301"},
		{"grant outlives session", "1800000600", "1800000299"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(exactPlanFixture, tc.original, tc.replacement, 1)
			require.NotEqual(t, exactPlanFixture, raw)
			_, err := verifyPlanFixture(t, raw)
			assert.ErrorIs(t, err, errPlanGrant)
		})
	}
}

func TestVerifyPlanStepRejectsInvalidEnvelopeAndLegacySignature(t *testing.T) {
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	grant := base64.StdEncoding.EncodeToString([]byte(exactPlanFixture))
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(exactPlanFixture)))
	legacy := base64.StdEncoding.EncodeToString(ed25519.Sign(private, BuildCanonicalPayload(
		&protocol.Command{ID: "c1", Shell: "system", Line: "uptime", User: "operator", Group: "ops"},
		"s1",
	)))
	for _, tc := range []struct{ name, grant, signature string }{
		{"missing signature", grant, ""},
		{"legacy signature", grant, legacy},
		{"signature newline", grant, signature[:4] + "\n" + signature[4:]},
		{"signature missing padding", grant, strings.TrimRight(signature, "=")},
		{"signature wrong length", grant, base64.StdEncoding.EncodeToString(make([]byte, 63))},
		{"grant newline", grant[:4] + "\n" + grant[4:], signature},
		{"grant wrong alphabet", "_" + grant[1:], signature},
		{"grant overpadding", grant + "=", signature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := json.Marshal(map[string]string{
				"query": "plan_step", "grant": tc.grant, "key_id": "k1", "signature": tc.signature,
			})
			require.NoError(t, err)
			_, err = VerifyPlanStep(payload, "s1", "prod", func(string) (ed25519.PublicKey, error) {
				return public, nil
			})
			assert.Error(t, err)
		})
	}
}

func TestVerifyPlanStepCanonicalFile(t *testing.T) {
	digest := strings.Repeat("a", 64)
	canonical := `{"args":["first","second\\third",">"],"interpreter":"/bin/sh","path":"/tmp/script","sha256":"sha256:` + digest + `"}`
	for _, tc := range []struct {
		name, data string
		valid      bool
	}{
		{"ordered arguments", canonical, true},
		{"null args", strings.Replace(canonical, `["first","second\\third",">"]`, "null", 1), false},
		{"relative interpreter", strings.Replace(canonical, "/bin/sh", "sh", 1), false},
		{"duplicate path", strings.Replace(canonical, `"path":`, `"path":"/tmp/other","path":`, 1), false},
		{"extra field", strings.Replace(canonical, `"path":`, `"extra":"","path":`, 1), false},
		{"noncanonical whitespace", strings.Replace(canonical, `"path":`, `"path": `, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var encoded strings.Builder
			enc := json.NewEncoder(&encoded)
			enc.SetEscapeHTML(false)
			require.NoError(t, enc.Encode(tc.data))
			raw := strings.Replace(exactPlanFixture, `"data":""`, `"data":`+strings.TrimSuffix(encoded.String(), "\n"), 1)
			raw = strings.Replace(raw, `"shell":"system"`, `"shell":"file"`, 1)
			_, err := verifyPlanFixture(t, raw)
			if tc.valid {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, errPlanGrant)
			}
		})
	}
}

func TestPlanStepCanonicalJSONMatchesPython(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python fixture generator is unavailable")
	}
	for _, shell := range []string{"system", "file"} {
		t.Run(shell, func(t *testing.T) {
			program := `
import json
import sys

def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

grant = json.load(sys.stdin)
grant["line"] = "printf literal \\u2028 and raw \u2028\u2029"
if sys.argv[1] == "file":
    grant["shell"] = "file"
    grant["data"] = canonical({
        "args": ["first", "second\\third", "\u2028", "\u2029"],
        "interpreter": "/bin/sh",
        "path": "/tmp/script",
        "sha256": "sha256:" + "a" * 64,
    })
sys.stdout.buffer.write(canonical(grant).encode("utf-8"))
`
			cmd := exec.Command(python, "-I", "-c", program, shell)
			cmd.Stdin = strings.NewReader(exactPlanFixture)
			raw, err := cmd.Output()
			require.NoError(t, err)
			grant, err := verifyPlanFixture(t, string(raw))
			require.NoError(t, err)
			assert.Equal(t, shell, grant.Shell)
			assert.Equal(t, "printf literal \\u2028 and raw \u2028\u2029", grant.Line)
		})
	}
}

func TestPreviousNonce(t *testing.T) {
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{"", true}, {"AAECAwQFBgcICQoLDA0ODw", true}, {"AAECAwQFBgcICQoLDA0ODx", false}, {"AA", false},
	} {
		raw := strings.Replace(exactPlanFixture, `"previous_nonce":""`, `"previous_nonce":"`+tc.value+`"`, 1)
		_, err := verifyPlanFixture(t, raw)
		if tc.valid {
			assert.NoError(t, err)
		} else {
			assert.ErrorIs(t, err, errPlanGrant)
		}
	}
}
