package primary

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/retry"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/runner"
)

const (
	registerPath = "/api/servers/servers/register/"

	registerRetryInitial = time.Second
	registerRetryMax     = 15 * time.Second
	registerRetryLimit   = time.Minute
	// registerWaitLimit replaces registerRetryLimit once the server names a wait,
	// as it does when many servers register from one address.
	registerWaitLimit = 10 * time.Minute
)

// Registrar registers a server with its installation key.
type Registrar struct {
	Client        *http.Client
	ServerURL     string
	Authorization string
}

// Workspace is one that registers servers with an installation key.
type Workspace struct {
	ID   string
	Salt []byte
}

// Registered is the server that a registration created.
type Registered struct {
	ID   string
	Name string
}

// RefusedError is a clear refusal. Its text is what a refused registration has
// always printed.
type RefusedError struct {
	StatusCode int
	Code       string
	Body       []byte
	// Known means that Alpacon sends this code with this status. Any other answer can
	// come from a proxy, and it says nothing about the attempt.
	Known bool
	// Ended means that the attempt can never succeed.
	Ended bool
	// Unsure means that an earlier send of the attempt had no clear answer, so its
	// server may exist.
	Unsure bool
	// redirect replaces Body in the text. Such a body can hold the whole target.
	redirect string
}

// refusals are the answers of Alpacon that refuse a registration, and whether they end
// the attempt. The others leave it for a later run.
var refusals = map[int]map[string]bool{
	http.StatusBadRequest: {
		"clone_invalid_request":             true,
		"clone_invalid_fingerprint":         true,
		"registration_token_no_access_path": true,
		"server_invalid_name":               true,
		"server_tags_invalid_type":          true,
		"server_tags_key_invalid":           true,
		"server_tags_key_too_long":          true,
		"server_tags_too_many":              true,
		"server_tags_value_too_long":        true,
	},
	http.StatusPaymentRequired: {"server_limit_exceeded": false},
	http.StatusForbidden: {
		"api_token_scope_missing": true,
		"permission_denied":       true,
		"workspace_suspended":     true,
	},
	http.StatusConflict: {
		"clone_identity_changed":                  false,
		"server_tags_required_policy_key_missing": true,
	},
}

func (e *RefusedError) Error() string {
	if e.redirect != "" {
		return fmt.Sprintf("registration failed (status %d): %s", e.StatusCode, e.redirect)
	}
	return fmt.Sprintf("registration failed (status %d): %s", e.StatusCode, e.Body)
}

// Workspace asks the server for its protected registration. It returns nil when
// there is none. Without answered it was not clearly Alpacon that said so, but maybe
// a proxy or a server from before this feature. It asks only at the entered address,
// so a redirect is no answer either.
func (r *Registrar) Workspace(ctx context.Context) (found *Workspace, answered bool, err error) {
	nonce, err := randomNonce()
	if err != nil {
		return nil, false, err
	}
	err = r.retry(ctx, func() error {
		resp, body, err := r.challenge(ctx, nonce)
		if err != nil {
			return err
		}
		if isRedirect(resp) {
			answered = false
			return nil
		}
		answered = true
		code := runner.NewHandshakeError(resp, nil).Code
		switch resp.StatusCode {
		case http.StatusNotFound:
			answered = code == "api_not_found"
			return nil
		case http.StatusForbidden, http.StatusMethodNotAllowed:
			if code == "" {
				answered = false
				return nil
			}
		}
		if resp.StatusCode != http.StatusOK {
			return refuse(resp, body, false)
		}
		issued, id, err := parseChallenge(body)
		if err != nil {
			return err
		}
		found = &Workspace{ID: id, Salt: issued.salt}
		return nil
	})
	return found, answered, err
}

// SameOrigin reports whether two URLs have the same scheme, host and port.
func SameOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if u.Port() == "" {
			return map[string]string{"http": "80", "https": "443"}[strings.ToLower(u.Scheme)]
		}
		return u.Port()
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func isRedirect(resp *http.Response) bool { return resp.StatusCode >= 300 && resp.StatusCode < 400 }

// redirectText is RedirectText for an answer that was not followed.
func redirectText(resp *http.Response) string {
	if !isRedirect(resp) {
		return ""
	}
	if target, err := resp.Location(); err == nil && resp.Request != nil {
		if text := RedirectText(resp.Request.URL, target); text != "" {
			return text
		}
	}
	return "the server redirected the request"
}

// plainHost matches the hosts that a shell reads as one word.
var plainHost = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]+$`)

// RedirectText tells the operator where a redirect of sent leads. It names only the
// address, and only a plain one, since the redirect chooses it and the operator may
// paste it into a shell. It is empty when sent stays as it is.
func RedirectText(sent, target *url.URL) string {
	address := (&url.URL{Scheme: target.Scheme, Host: target.Host}).String()
	switch {
	case !plainHost.MatchString(target.Host):
		return "the server redirected the request to an address that is not valid"
	case SameOrigin(sent, target):
		if sent.Path == target.Path {
			return ""
		}
		return fmt.Sprintf("the server redirected the request to another path on %s; run the command again with the full address of your workspace, including its path", address)
	case strings.EqualFold(sent.Scheme, "https") && !strings.EqualFold(target.Scheme, "https"):
		return fmt.Sprintf("the server redirected the request to %s, an address without TLS, and that is refused", address)
	}
	return fmt.Sprintf("the server redirected the request. If %s is the address of your workspace, run the command again with --url %[1]s", address)
}

// Register sends a sealed attempt until the server answers clearly. It repeats
// the same bytes each time, so a lost answer never leads to a second server.
// unsure tells that an earlier run may have sent it.
func (r *Registrar) Register(ctx context.Context, store *identity.Store, workspace *Workspace, attempt identity.Attempt, unsure bool) (Registered, error) {
	body, err := store.RegistrationBody(ctx, attempt.ID)
	if err != nil {
		return Registered{}, err
	}
	defer clear(body)
	var result Registered
	err = r.retry(ctx, func() error {
		resp, reply, err := r.challenge(ctx, attempt.ClientNonce)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			// This one refuses the token and not the attempt.
			return refuse(resp, reply, false)
		}
		issued, id, err := parseChallenge(reply)
		if err != nil {
			return err
		}
		if id != workspace.ID || !bytes.Equal(issued.salt, workspace.Salt) {
			return retry.Permanent(errors.New("another workspace answered during the registration"))
		}
		proof, err := attempt.SignProof(ctx, identity.Proof{
			Purpose: "register", WorkspaceID: id, SubjectID: attempt.ID,
			ChallengeID: issued.id, Nonce: issued.nonce, Method: http.MethodPost, Path: registerPath,
		})
		if err != nil {
			return retry.Permanent(fmt.Errorf("sign identity proof: %w", err))
		}
		resp, reply, err = send(ctx, r.Client, noRedirect, r.ServerURL+registerPath, map[string]string{
			"Authorization":            r.Authorization,
			agentlease.ChallengeHeader: issued.id,
			agentlease.KeyHeader:       attempt.PublicKey,
			agentlease.ProofHeader:     proof,
		}, body)
		if err != nil {
			unsure = true
			return err
		}
		if resp.StatusCode != http.StatusCreated {
			err := refuse(resp, reply, true)
			if refusal, ok := errors.AsType[*RefusedError](err); ok {
				refusal.Unsure, refusal.Ended = unsure, refusal.Ended && !unsure
			} else if status := resp.StatusCode; status >= 500 || status < 300 || status == http.StatusRequestTimeout {
				unsure = true
			}
			return err
		}
		if result, err = parseRegistered(reply); err != nil {
			unsure = true
		}
		return err
	})
	return result, err
}

func (r *Registrar) challenge(ctx context.Context, nonce string) (*http.Response, []byte, error) {
	return send(ctx, r.Client, noRedirect, r.ServerURL+challengePath, map[string]string{"Authorization": r.Authorization},
		[]byte(`{"purpose":"register","client_nonce":"`+nonce+`"}`))
}

func parseRegistered(reply []byte) (Registered, error) {
	fields, err := parseMembers(reply)
	if err != nil {
		return Registered{}, err
	}
	var result Registered
	var kind string
	var errs [3]error
	result.ID, errs[0] = fields.id("id")
	result.Name, errs[1] = fields.text("name")
	kind, errs[2] = fields.text("registration_result")
	if err := errors.Join(errs[:]...); err != nil {
		return Registered{}, err
	}
	if string(fields["identity_protocol"]) != "1" || (kind != "created" && kind != "renewed") {
		return Registered{}, errors.New("unsupported registration answer")
	}
	return result, nil
}

// refuse sorts an unwanted answer: a permanent *RefusedError when it is clear, or
// a *runner.HandshakeError to try again after. Only the answer to a sent attempt
// can end it, and only one of refusals.
func refuse(resp *http.Response, body []byte, sent bool) error {
	refusal := runner.NewHandshakeError(resp, errors.New("the registration was not accepted"))
	status := resp.StatusCode
	switch {
	case status == http.StatusRequestTimeout, status == http.StatusTooManyRequests, status >= 500, status < 300:
		return refusal
	case sent && (status == http.StatusUnauthorized || status == http.StatusNotFound):
		return refusal // 401 is about the challenge, and the next try has a new one
	}
	var reply struct{ Code string }
	_ = json.Unmarshal(body, &reply)
	ends, known := refusals[status][reply.Code]
	return retry.Permanent(&RefusedError{StatusCode: status, Code: reply.Code, Body: body, Known: known, Ended: sent && ends, redirect: redirectText(resp)})
}

// retry repeats try until its error is permanent or the time is up. It waits as
// long as the server asks.
func (r *Registrar) retry(ctx context.Context, try func() error) error {
	backoff := retry.ExponentialBackoff{InitialInterval: registerRetryInitial, MaxInterval: registerRetryMax}
	limit, start := registerRetryLimit, time.Now()
	for {
		err := try()
		if err == nil {
			return nil
		}
		if final, ok := errors.AsType[*retry.PermanentError](err); ok {
			return final.Err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		wait := backoff.NextBackOff()
		if refusal, ok := errors.AsType[*runner.HandshakeError](err); ok {
			if seconds, parseErr := strconv.Atoi(refusal.RetryAfter); parseErr == nil && seconds > 0 {
				wait += min(time.Duration(seconds)*time.Second, registerWaitLimit)
				limit = registerWaitLimit
			}
		}
		if time.Since(start)+wait > limit {
			return fmt.Errorf("the server gave no clear answer; run the same command again later: %w", err)
		}
		if err := sleep(ctx, wait); err != nil {
			return err
		}
	}
}
