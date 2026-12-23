package primary

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/alpacax/alpamon/v2/pkg/utils"
)

const (
	apiPrefix       = "/api/servers/agent-identity/"
	challengePath   = apiPrefix + "challenge/"
	maxResponseSize = 64 << 10
)

// challenge is what one proof answers. It is good for one request.
type challenge struct {
	id    string
	nonce string
	salt  []byte
}

// post sends one identity request and returns the body of a 200 response. A
// refusal comes back as a *runner.HandshakeError, as one of the dial does.
func (r *Runtime) post(ctx context.Context, path string, headers map[string]string, body any) ([]byte, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, utils.JoinPath(r.config.ServerURL, path), bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", utils.GetUserAgent("alpamon"))
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	client := *r.config.Client
	// A proof is for this server only.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, utils.HostOnlyURLError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		refusal := &runner.HandshakeError{
			StatusCode: resp.StatusCode, RetryAfter: resp.Header.Get("Retry-After"),
			Err: errors.New("identity request refused"),
		}
		if fields, err := parseMembers(reply); err == nil {
			refusal.Code, _ = fields.text("code")
		}
		return nil, refusal
	}
	return reply, nil
}

func (r *Runtime) requestChallenge(ctx context.Context, workspace, purpose, clientNonce string, headers map[string]string) (challenge, error) {
	reply, err := r.post(ctx, challengePath, headers, map[string]string{"purpose": purpose, "client_nonce": clientNonce})
	if err != nil {
		return challenge{}, err
	}
	fields, err := parseMembers(reply)
	if err != nil {
		return challenge{}, err
	}
	var result challenge
	var errs [4]error
	var issuer, salt string
	issuer, errs[0] = fields.id("workspace_id")
	result.id, errs[1] = fields.id("challenge_id")
	result.nonce, errs[2] = fields.text("nonce")
	salt, errs[3] = fields.text("salt")
	if err := errors.Join(errs[:]...); err != nil {
		return challenge{}, err
	}
	if string(fields["protocol"]) != "1" {
		return challenge{}, errors.New("unsupported identity protocol")
	}
	if issuer != workspace {
		return challenge{}, errors.New("the identity challenge is for another workspace")
	}
	result.salt, err = base64.RawURLEncoding.Strict().DecodeString(salt)
	return result, err
}

// prove signs one request with key and returns its identity headers.
func (r *Runtime) prove(ctx context.Context, binding identity.Binding, key identity.Key, issued challenge, purpose, method, path string) (map[string]string, error) {
	fingerprint, err := r.config.Fingerprint(ctx, issued.salt, binding.SkipCloud)
	if err != nil {
		return nil, err
	}
	vector, err := fingerprint.Header()
	if err != nil {
		return nil, err
	}
	proof, err := key.SignProof(ctx, identity.Proof{
		Purpose: purpose, WorkspaceID: binding.WorkspaceID, SubjectID: binding.ServerID,
		ChallengeID: issued.id, Nonce: issued.nonce, Method: method, Path: path, Fingerprint: fingerprint,
	})
	if err != nil {
		return nil, fmt.Errorf("sign identity proof: %w", err)
	}
	return map[string]string{
		agentlease.FingerprintHeader: vector,
		agentlease.ChallengeHeader:   issued.id,
		agentlease.KeyHeader:         key.PublicKey,
		agentlease.ProofHeader:       proof,
	}, nil
}

// recover sends one restricted request, which key alone authorizes.
func (r *Runtime) recover(ctx context.Context, binding identity.Binding, key identity.Key, path, clientNonce string, body any) (members, error) {
	issuance, err := key.SignChallenge(ctx, identity.ChallengeIssuance{
		Purpose: "recover", WorkspaceID: binding.WorkspaceID, SourceID: binding.ServerID, ClientNonce: clientNonce,
	})
	if err != nil {
		return nil, fmt.Errorf("sign identity challenge: %w", err)
	}
	issued, err := r.requestChallenge(ctx, binding.WorkspaceID, "recover", clientNonce, map[string]string{
		agentlease.SourceHeader: binding.ServerID,
		agentlease.KeyHeader:    key.PublicKey,
		agentlease.ProofHeader:  issuance,
	})
	if err != nil {
		return nil, err
	}
	headers, err := r.prove(ctx, binding, key, issued, "recover", http.MethodPost, path)
	if err != nil {
		return nil, err
	}
	reply, err := r.post(ctx, path, headers, body)
	if err != nil {
		return nil, err
	}
	return parseMembers(reply)
}

func randomNonce() (string, error) {
	raw := make([]byte, sha256.Size)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
