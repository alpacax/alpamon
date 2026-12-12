package signing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
)

const PlanStepSignatureV1 = "plan_step_signature_v1"

const maxPlanInteger = 1 << 53

var (
	errPlanEnvelope   = errors.New("invalid plan_step envelope")
	errPlanGrant      = errors.New("invalid plan_step grant")
	planDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	fileDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// PlanStepGrant contains the signed operands in canonical key order.
type PlanStepGrant struct {
	AllowSh              bool              `json:"allow_sh"`
	CommandID            string            `json:"command_id"`
	Data                 string            `json:"data"`
	EnrollmentID         string            `json:"enrollment_id"`
	Env                  map[string]string `json:"env"`
	ExpiresAt            int64             `json:"expires_at"`
	Format               string            `json:"format"`
	GroupName            string            `json:"groupname"`
	IssuedAt             int64             `json:"issued_at"`
	KeyID                string            `json:"key_id"`
	Line                 string            `json:"line"`
	Nonce                string            `json:"nonce"`
	PlanDigest           string            `json:"plan_digest"`
	PreviousNonce        string            `json:"previous_nonce"`
	RequesterID          string            `json:"requester_id"`
	ServerID             string            `json:"server_id"`
	Shell                string            `json:"shell"`
	SignerEnvironment    string            `json:"signer_environment"`
	StepIndex            int64             `json:"step_index"`
	Username             string            `json:"username"`
	WorkSessionExpiresAt int64             `json:"work_session_expires_at"`
	WorkSessionID        string            `json:"work_session_id"`
	WorkSessionRevision  string            `json:"work_session_revision"`
	WorkspaceID          string            `json:"workspace_id"`
}

type planFilePayload struct {
	Args        []string `json:"args"`
	Interpreter string   `json:"interpreter"`
	Path        string   `json:"path"`
	SHA256      string   `json:"sha256"`
}

// VerifyPlanStep authenticates the original grant bytes before decoding any
// signed operands. Key lookup must be scoped to the local signer environment.
func VerifyPlanStep(payload []byte, serverID, signerEnvironment string, lookup func(string) (ed25519.PublicKey, error)) (*PlanStepGrant, error) {
	fields, err := parsePlanEnvelope(payload)
	if err != nil {
		return nil, err
	}
	grantBytes, ok := decodeCanonicalBase64(base64.StdEncoding, fields["grant"])
	if !ok {
		return nil, errPlanEnvelope
	}
	signature, ok := decodeCanonicalBase64(base64.StdEncoding, fields["signature"])
	if !ok || len(signature) != ed25519.SignatureSize {
		return nil, errPlanEnvelope
	}
	key, err := lookup(fields["key_id"])
	if err != nil {
		return nil, err
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, grantBytes, signature) {
		return nil, ErrSignatureMismatch
	}

	var grant PlanStepGrant
	if !decodeCanonicalPlanJSON(grantBytes, &grant) ||
		grant.Format != PlanStepSignatureV1 || grant.KeyID != fields["key_id"] ||
		serverID == "" || grant.ServerID != serverID ||
		signerEnvironment == "" || grant.SignerEnvironment != signerEnvironment ||
		!grant.validOperands() {
		return nil, errPlanGrant
	}
	return &grant, nil
}

func parsePlanEnvelope(payload []byte) (map[string]string, error) {
	if !utf8.Valid(payload) {
		return nil, errPlanEnvelope
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil, errPlanEnvelope
	}
	fields := make(map[string]string, 3)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, errPlanEnvelope
		}
		if key != "query" && key != "grant" && key != "key_id" && key != "signature" {
			return nil, errPlanEnvelope
		}
		var value string
		if fields[key] != "" || decoder.Decode(&value) != nil || value == "" {
			return nil, errPlanEnvelope
		}
		fields[key] = value
	}
	if _, err := decoder.Token(); err != nil || len(fields) != 4 || fields["query"] != "plan_step" {
		return nil, errPlanEnvelope
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errPlanEnvelope
	}
	return fields, nil
}

func decodeCanonicalBase64(encoding *base64.Encoding, encoded string) ([]byte, bool) {
	decoded, err := encoding.Strict().DecodeString(encoded)
	return decoded, err == nil && encoding.EncodeToString(decoded) == encoded
}

// Equality with the typed encoding rejects duplicates, missing fields,
// alternate spellings, and string replacements made by encoding/json.
func decodeCanonicalPlanJSON(raw []byte, dst any) bool {
	if !utf8.Valid(raw) || json.Unmarshal(raw, dst) != nil {
		return false
	}
	var canonical bytes.Buffer
	encoder := json.NewEncoder(&canonical)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(dst) != nil {
		return false
	}
	return bytes.Equal(raw, unescapeLineSeparators(bytes.TrimSuffix(canonical.Bytes(), []byte("\n"))))
}

func (g *PlanStepGrant) validOperands() bool {
	if g.CommandID == "" || g.EnrollmentID == "" || g.WorkSessionID == "" ||
		g.Username == "" || g.GroupName == "" || g.Env == nil || !planDigestPattern.MatchString(g.PlanDigest) {
		return false
	}
	revision, err := strconv.ParseUint(g.WorkSessionRevision, 10, 64)
	if err != nil || strconv.FormatUint(revision, 10) != g.WorkSessionRevision {
		return false
	}
	if g.IssuedAt < 0 || g.ExpiresAt <= g.IssuedAt || g.ExpiresAt > maxPlanInteger ||
		g.ExpiresAt-g.IssuedAt > 300 || g.WorkSessionExpiresAt < g.ExpiresAt ||
		g.WorkSessionExpiresAt > maxPlanInteger || g.StepIndex < 0 || g.StepIndex > maxPlanInteger {
		return false
	}
	if !validPlanNonce(g.Nonce) || (g.PreviousNonce != "" && !validPlanNonce(g.PreviousNonce)) {
		return false
	}

	switch g.Shell {
	case "system":
		fields := strings.Fields(g.Line)
		if g.Data != "" || len(g.Env) != 0 || len(fields) == 0 ||
			(len(fields) == 1 && strings.ContainsAny(fields[0], `/\`)) {
			return false
		}
		if !g.AllowSh {
			_, err := common.SingleStartDirectArgs(g.Line)
			return err == nil
		}
		return true
	case "file":
		var file planFilePayload
		if g.AllowSh || !decodeCanonicalPlanJSON([]byte(g.Data), &file) ||
			file.Args == nil || !fileDigestPattern.MatchString(file.SHA256) {
			return false
		}
		_, err := (&protocol.Command{Data: g.Data}).ParseFileExecPayload()
		return err == nil
	default:
		return false
	}
}

func validPlanNonce(encoded string) bool {
	nonce, ok := decodeCanonicalBase64(base64.RawURLEncoding, encoded)
	return ok && len(nonce) == 16
}
