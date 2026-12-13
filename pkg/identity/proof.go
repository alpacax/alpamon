package identity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Generation is the wire generation, carried as a canonical decimal string.
type Generation uint64

func (g *Generation) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return errors.New("host generation must be a decimal string")
	}
	value, err := ParseGeneration(text)
	if err != nil {
		return err
	}
	*g = Generation(value)
	return nil
}

func (g Generation) MarshalJSON() ([]byte, error) {
	if g == 0 {
		return nil, errors.New("invalid host generation")
	}
	return json.Marshal(strconv.FormatUint(uint64(g), 10))
}

// Proof describes the fields signed for one request.
type Proof struct {
	Purpose          string
	WorkspaceID      string
	SubjectID        string
	ChallengeID      string
	Nonce            string
	Method           string
	Path             string
	Fingerprint      Fingerprint
	RegistrationBody []byte
}

// Transcript produces the exact bytes signed by the claimant.
func (p Proof) Transcript(publicKey ed25519.PublicKey) ([]byte, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.New("invalid claimant public key")
	}
	if p.Method == "" || strings.Trim(p.Method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" ||
		!strings.HasPrefix(p.Path, "/") || strings.ContainsAny(p.Path, "?#\x00\r\n") || !utf8.ValidString(p.Path) {
		return nil, errors.New("invalid proof method or path")
	}
	fields := [][]byte{[]byte("alpacon/agent-identity/v1"), []byte(p.Purpose)}
	for _, value := range []string{p.WorkspaceID, p.SubjectID, p.ChallengeID} {
		id, err := wireUUID(value)
		if err != nil {
			return nil, err
		}
		fields = append(fields, id[:])
	}
	nonce, err := decodeBase64(p.Nonce, sha256.Size)
	if err != nil {
		return nil, errors.New("invalid proof nonce")
	}
	fields = append(fields, nonce, []byte(p.Method), []byte(p.Path))
	vector, err := p.Fingerprint.transcriptFields()
	if err != nil {
		return nil, err
	}
	proposal, err := p.proposalDigest(publicKey)
	if err != nil {
		return nil, err
	}
	fields = append(fields, vector...)
	return lengthPrefixed(append(fields, publicKey, proposal)...)
}

func (p Proof) proposalDigest(publicKey ed25519.PublicKey) ([]byte, error) {
	if p.Purpose != "register" && len(p.RegistrationBody) != 0 {
		return nil, errors.New("unexpected registration body")
	}
	switch p.Purpose {
	case "register":
		if len(p.RegistrationBody) == 0 {
			return nil, errors.New("missing registration body")
		}
		digest := sha256.Sum256(p.RegistrationBody)
		return digest[:], nil
	case "convert":
		digest := sha256.Sum256(publicKey)
		return digest[:], nil
	case "connect", "recover", "renew_cert":
		return nil, nil
	default:
		return nil, errors.New("unsupported proof purpose")
	}
}

// Sign signs a proof transcript as unpadded base64url.
func (p Proof) Sign(key ed25519.PrivateKey) (string, error) {
	if len(key) != ed25519.PrivateKeySize {
		return "", errors.New("invalid claimant private key")
	}
	message, err := p.Transcript(key.Public().(ed25519.PublicKey))
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, message)), nil
}

// ChallengeIssuance is a key-only challenge request for a staged or enrolled key.
type ChallengeIssuance struct {
	Purpose     string `json:"purpose"`
	WorkspaceID string `json:"workspace_id"`
	SourceID    string `json:"source_id"`
	ClientNonce string `json:"client_nonce"`
}

func (c ChallengeIssuance) Transcript() ([]byte, error) {
	if c.Purpose != "convert" && c.Purpose != "recover" {
		return nil, errors.New("unsupported key-only challenge purpose")
	}
	workspace, err := wireUUID(c.WorkspaceID)
	if err != nil {
		return nil, err
	}
	source, err := wireUUID(c.SourceID)
	if err != nil {
		return nil, err
	}
	nonce, err := decodeBase64(c.ClientNonce, sha256.Size)
	if err != nil {
		return nil, errors.New("invalid client nonce")
	}
	return lengthPrefixed([]byte("alpacon/agent-identity/challenge/v1"), []byte(c.Purpose), workspace[:], source[:], nonce)
}

// ParseGeneration parses the canonical wire representation. Persisted server
// generations must additionally fit in a positive signed 64-bit integer.
func ParseGeneration(value string) (uint64, error) {
	if value == "" || value[0] == '0' || strings.Trim(value, "0123456789") != "" {
		return 0, errors.New("invalid host generation")
	}
	generation, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, errors.New("invalid host generation")
	}
	return generation, nil
}

func wireUUID(value string) (uuid.UUID, error) {
	id, err := uuid.Parse(value)
	if err != nil || id == uuid.Nil || id.String() != value {
		return uuid.Nil, errors.New("invalid identity UUID")
	}
	return id, nil
}

func decodeBase64(value string, size int) ([]byte, error) {
	if len(value) != base64.RawURLEncoding.EncodedLen(size) {
		return nil, errors.New("invalid base64url length")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != size || base64.RawURLEncoding.EncodeToString(raw) != value {
		return nil, errors.New("invalid canonical base64url value")
	}
	return raw, nil
}

func lengthPrefixed(fields ...[]byte) ([]byte, error) {
	var message []byte
	for _, field := range fields {
		if uint64(len(field)) > math.MaxUint32 {
			return nil, errors.New("proof field too long")
		}
		message = binary.BigEndian.AppendUint32(message, uint32(len(field)))
		message = append(message, field...)
	}
	return message, nil
}
