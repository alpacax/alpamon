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

// noRedirect keeps a proof at the server that it is for.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// send posts data and returns the response with its body read. The client or ctx
// bounds it.
func send(ctx context.Context, client *http.Client, redirect func(*http.Request, []*http.Request) error, url string, headers map[string]string, data []byte) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", utils.GetUserAgent("alpamon"))
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	bounded := *client
	bounded.CheckRedirect = redirect
	resp, err := bounded.Do(req)
	if err != nil {
		return nil, nil, utils.HostOnlyURLError(err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	_ = resp.Body.Close()
	if err != nil {
		return nil, nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, body, nil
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
	resp, reply, err := send(ctx, r.config.Client, noRedirect, utils.JoinPath(r.config.ServerURL, path), headers, data)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, runner.NewHandshakeError(resp, errors.New("identity request refused"))
	}
	return reply, nil
}

func (r *Runtime) requestChallenge(ctx context.Context, workspace, purpose, clientNonce string, headers map[string]string) (challenge, error) {
	reply, err := r.post(ctx, challengePath, headers, map[string]string{"purpose": purpose, "client_nonce": clientNonce})
	if err != nil {
		return challenge{}, err
	}
	result, issuer, err := parseChallenge(reply)
	if err != nil {
		return challenge{}, err
	}
	if issuer != workspace {
		return challenge{}, errors.New("the identity challenge is for another workspace")
	}
	return result, nil
}

// HostFingerprint identifies the host that this runs on for the workspace of binding.
func (r *Runtime) HostFingerprint(ctx context.Context, binding identity.Binding) (identity.Fingerprint, error) {
	nonce, err := randomNonce()
	if err != nil {
		return identity.Fingerprint{}, err
	}
	issued, err := r.requestChallenge(ctx, binding.WorkspaceID, "connect", nonce, map[string]string{"Authorization": r.config.Authorization})
	if err != nil {
		return identity.Fingerprint{}, err
	}
	return r.config.Fingerprint(ctx, issued.salt, binding.SkipCloud)
}

// parseChallenge also returns the workspace that issued the challenge.
func parseChallenge(reply []byte) (result challenge, issuer string, err error) {
	fields, err := parseMembers(reply)
	if err != nil {
		return challenge{}, "", err
	}
	var errs [4]error
	var salt string
	issuer, errs[0] = fields.id("workspace_id")
	result.id, errs[1] = fields.id("challenge_id")
	result.nonce, errs[2] = fields.text("nonce")
	salt, errs[3] = fields.text("salt")
	if err := errors.Join(errs[:]...); err != nil {
		return challenge{}, "", err
	}
	if string(fields["protocol"]) != "1" {
		return challenge{}, "", errors.New("unsupported identity protocol")
	}
	result.salt, err = base64.RawURLEncoding.Strict().DecodeString(salt)
	return result, issuer, err
}

// prove signs one request with key and returns its identity headers.
func prove(ctx context.Context, binding identity.Binding, key identity.Key, fingerprint identity.Fingerprint, issued challenge, purpose, method, path string) (map[string]string, error) {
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
	fingerprint, err := r.config.Fingerprint(ctx, issued.salt, binding.SkipCloud)
	if err != nil {
		return nil, err
	}
	headers, err := prove(ctx, binding, key, fingerprint, issued, "recover", http.MethodPost, path)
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
