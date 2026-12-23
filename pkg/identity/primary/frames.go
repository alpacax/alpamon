package primary

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/google/uuid"
)

const (
	queryPrefix  = "identity."
	maxFrameSize = 4096
	maxGrant     = 45 * time.Second
)

var errMalformed = errors.New("malformed identity message")

// members holds the fields of one JSON object that names no field twice.
type members map[string]json.RawMessage

func parseMembers(data []byte) (members, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return nil, errMalformed
	}
	result := make(members)
	for dec.More() {
		token, err := dec.Token()
		name, ok := token.(string)
		if err != nil || !ok || result[name] != nil {
			return nil, errMalformed
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, errMalformed
		}
		result[name] = value
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return nil, errMalformed
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errMalformed
	}
	return result, nil
}

func (m members) text(name string) (string, error) {
	var value *string
	if raw := m[name]; raw == nil || json.Unmarshal(raw, &value) != nil || value == nil {
		return "", fmt.Errorf("%w: %s", errMalformed, name)
	}
	return *value, nil
}

func (m members) id(name string) (string, error) {
	value, err := m.text(name)
	if err != nil {
		return "", err
	}
	if !validID(value) {
		return "", fmt.Errorf("%w: %s", errMalformed, name)
	}
	return value, nil
}

func (m members) generation(name string) (string, error) {
	value, err := m.text(name)
	if err != nil {
		return "", err
	}
	if _, err := identity.ParseGeneration(value); err != nil {
		return "", fmt.Errorf("%w: %s", errMalformed, name)
	}
	return value, nil
}

// bytes32 returns the canonical padded base64 text of 32 bytes.
func (m members) bytes32(name string) (string, error) {
	value, err := m.text(name)
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != value {
		return "", fmt.Errorf("%w: %s", errMalformed, name)
	}
	return value, nil
}

func (m members) grant(name string) (time.Duration, error) {
	raw := string(m[name])
	ms, err := strconv.Atoi(raw)
	if err != nil || strconv.Itoa(ms) != raw || ms < 1 || int64(ms) > maxGrant.Milliseconds() {
		return 0, fmt.Errorf("%w: %s", errMalformed, name)
	}
	return time.Duration(ms) * time.Millisecond, nil
}

// parseFrame returns the query of an identity message without its prefix. Every
// other message gives an empty query. Fields this version does not know are kept
// out of the checks, so a later server can add one.
func parseFrame(message []byte) (string, members, error) {
	if len(message) > maxFrameSize || !bytes.Contains(message, []byte(queryPrefix)) {
		return "", nil, nil
	}
	envelope, err := parseMembers(message)
	if err != nil {
		return "", nil, nil // not an identity message; the caller reports it
	}
	query, err := envelope.text("query")
	name, found := strings.CutPrefix(query, queryPrefix)
	if err != nil || !found {
		return "", nil, nil
	}
	data, err := parseMembers(envelope["data"])
	return name, data, err
}

type admitted struct {
	server, generation, connection, secret string
	grant                                  time.Duration
}

func parseAdmitted(data members) (result admitted, err error) {
	var errs [5]error
	result.server, errs[0] = data.id("server_id")
	result.generation, errs[1] = data.generation("host_generation")
	result.connection, errs[2] = data.id("connection_id")
	result.secret, errs[3] = data.bytes32("connection_secret")
	result.grant, errs[4] = data.grant("grant_ms")
	return result, errors.Join(errs[:]...)
}

type renewal struct {
	Connection string `json:"connection_id"`
	Generation string `json:"host_generation"`
	Nonce      string `json:"nonce"`
}

func parseRenewed(data members) (result renewal, grant time.Duration, err error) {
	var errs [4]error
	result.Connection, errs[0] = data.id("connection_id")
	result.Generation, errs[1] = data.generation("host_generation")
	result.Nonce, errs[2] = data.bytes32("nonce")
	grant, errs[3] = data.grant("grant_ms")
	return result, grant, errors.Join(errs[:]...)
}

type liveness struct {
	Probe      string `json:"probe_id"`
	Connection string `json:"connection_id"`
	Generation string `json:"host_generation"`
	Nonce      string `json:"nonce"`
	Key        string `json:"claim_public_key"`
}

func parseLiveness(data members) (result liveness, err error) {
	var errs [4]error
	result.Probe, errs[0] = data.id("probe_id")
	result.Connection, errs[1] = data.id("connection_id")
	result.Generation, errs[2] = data.generation("host_generation")
	result.Nonce, errs[3] = data.bytes32("nonce")
	return result, errors.Join(errs[:]...)
}

type overlap struct {
	Probe string `json:"probe_id"`
	Nonce string `json:"nonce"`
	Key   string `json:"claim_public_key"`
}

func parseOverlap(data members) (result overlap, err error) {
	var errs [2]error
	result.Probe, errs[0] = data.id("probe_id")
	result.Nonce, errs[1] = data.bytes32("nonce")
	return result, errors.Join(errs[:]...)
}

func frame(query string, data any) any {
	return struct {
		Query string `json:"query"`
		Data  any    `json:"data"`
	}{queryPrefix + query, data}
}

func validID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

// wireKey turns the base64url text of a public key into the form frames carry.
func wireKey(key identity.Key) (string, error) {
	return recode(key.PublicKey, base64.RawURLEncoding, base64.StdEncoding)
}

func recode(value string, from, to *base64.Encoding) (string, error) {
	raw, err := from.DecodeString(value)
	if err != nil {
		return "", err
	}
	return to.EncodeToString(raw), nil
}
