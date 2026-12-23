package primary

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog/log"
)

const claimsPath = apiPrefix + "claims/"

// maxConflicts is how many times in a row the server has to call a claim key
// ambiguous before it is given up. An approval can meet a single conflict.
const maxConflicts = 3

var claimIntervals = []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute}

type claimStatus struct {
	caseID, state, target, generation string
}

// claimAfter saves the claim that a refusal names, then waits on it.
func (r *Runtime) claimAfter(ctx context.Context, refusal error) error {
	if closed, ok := errors.AsType[*websocket.CloseError](refusal); ok && closed.Code == closeClonePending {
		if id, found := strings.CutPrefix(closed.Text, "clone_pending "); found && validID(id) {
			if err := r.config.Store.SetCase(ctx, r.config.ServerID, id); err != nil {
				log.Error().Err(err).Msg("Failed to save the claim of this installation.")
			}
		}
	}
	r.discover = false
	return r.waitForClaim(ctx, true)
}

// waitForClaim polls the claim of this installation until it is settled. It
// returns nil when the next connection attempt may follow at once. With delayed
// the first poll waits for its interval too.
func (r *Runtime) waitForClaim(ctx context.Context, delayed bool) error {
	last, conflicts := "", 0
	var asked time.Duration // the wait that the last refusal named
	for attempt := 0; ; attempt++ {
		if delayed || attempt > 0 {
			step := attempt
			if !delayed {
				step--
			}
			interval := claimIntervals[min(step, len(claimIntervals)-1)]
			wait := max(time.Duration(float64(interval)*(0.8+0.4*r.random())), r.later(asked))
			if err := r.sleep(ctx, wait); err != nil {
				return err
			}
		}
		if r.isStopped() {
			return halt(ctx)
		}
		binding, err := r.config.Store.Binding(ctx, r.config.ServerID)
		if err != nil {
			return err
		}
		key := binding.Keys[0]
		if binding.Candidate != nil {
			key = *binding.Candidate
		}
		status, err := r.claimStatus(ctx, binding, key, "")
		if err == nil {
			conflicts = 0
			if binding.CaseID == "" {
				if err := r.config.Store.SetCase(ctx, r.config.ServerID, status.caseID); err != nil {
					return err
				}
			}
		}
		if err == nil && status.state == "ready" {
			err = r.activate(ctx, binding, key, status)
			if err == nil {
				return halt(ctx) // the restart is under way
			}
		}
		asked = 0
		if refusal, refused := errors.AsType[*runner.HandshakeError](err); refused && refusal.StatusCode == http.StatusConflict && refusal.Code == "clone_identity_changed" {
			conflicts++
		} else {
			conflicts = 0
		}
		if err != nil {
			_, asked = classify(err)
			switch {
			case ctx.Err() != nil:
				return ctx.Err()
			case isNoClaim(err):
				if err := r.config.Store.SetCase(ctx, r.config.ServerID, ""); err != nil {
					return err
				}
				if delayed || attempt > 0 {
					return err // the connection was refused, so do not hurry back
				}
				return nil
			case conflicts > 0:
				if binding, err = r.config.Store.Binding(ctx, r.config.ServerID); err != nil {
					return err
				}
				if conflicts < maxConflicts || binding.Activating {
					break
				}
				// More than one installation proved this key. The next probe gets a new one.
				if err := r.config.Store.DropClaim(ctx, r.config.ServerID); err != nil {
					return err
				}
				return r.sleep(ctx, r.later(defaultWait))
			case binding.CaseID == "" && !delayed:
				r.discover = true
				if asked > 0 {
					return r.sleep(ctx, r.later(asked))
				}
				return err // it is not known that there is a claim
			}
			log.Debug().Err(err).Msg("Failed to read the state of the claim.")
			continue
		}
		if status.state != last {
			last = status.state
			log.Warn().Str("claim", shortID(status.caseID)).Str("state", status.state).Str("public_key", key.PublicKey).
				Msg("Another installation holds this server. An administrator has to decide about this one in Alpacon.")
		}
	}
}

// claimStatus reads the state of the claim that key made. With codeDigest it also
// publishes the digest of a code, which needs a known claim.
func (r *Runtime) claimStatus(ctx context.Context, binding identity.Binding, key identity.Key, codeDigest string) (claimStatus, error) {
	path := claimsPath + "status/"
	if binding.CaseID != "" {
		path = claimsPath + binding.CaseID + "/status/"
	}
	nonce, body := codeDigest, map[string]string{"code_digest": codeDigest}
	if codeDigest == "" {
		var err error
		if nonce, err = randomNonce(); err != nil {
			return claimStatus{}, err
		}
		body = map[string]string{}
	}
	fields, err := r.recover(ctx, binding, key, path, nonce, body)
	if err != nil {
		return claimStatus{}, err
	}
	result := claimStatus{caseID: binding.CaseID}
	if result.caseID == "" {
		if result.caseID, err = fields.id("case_id"); err != nil {
			return claimStatus{}, err
		}
	}
	if result.state, err = fields.text("state"); err != nil {
		return claimStatus{}, err
	}
	switch result.state {
	case "pending", "blocked", "retired":
		return result, nil
	case "ready":
		var errs [2]error
		result.target, errs[0] = fields.id("target_id")
		result.generation, errs[1] = fields.generation("generation")
		return result, errors.Join(errs[:]...)
	}
	return claimStatus{}, errors.New("unknown claim state")
}

// activate takes over the server that the claim was decided for. Repeating it
// after a lost reply sends the same saved secret.
func (r *Runtime) activate(ctx context.Context, binding identity.Binding, key identity.Key, status claimStatus) error {
	if binding.Candidate == nil {
		return errors.New("the claim belongs to another key")
	}
	secret, err := r.config.Store.PrepareHandoff(ctx, status.caseID)
	if err != nil {
		return err
	}
	commitment := sha256.Sum256([]byte(secret))
	fields, err := r.recover(ctx, binding, key, claimsPath+status.caseID+"/activate/",
		base64.RawURLEncoding.EncodeToString(commitment[:]), map[string]string{
			"target_id": status.target, "generation": status.generation, "prospective_secret": secret,
		})
	if err != nil {
		return err
	}
	server, err := fields.id("server_id")
	if err != nil {
		return err
	}
	generation, err := fields.generation("generation")
	if err != nil {
		return err
	}
	if server != status.target || generation != status.generation {
		return errors.New("the activation answered for another server")
	}
	if err := r.config.Store.CommitHandoff(ctx, r.config.ServerURL, r.config.ServerID, server); err != nil {
		return err
	}
	log.Info().Str("claim", shortID(status.caseID)).Str("server_id", server).Msg("This installation now has its own server identity. Restarting.")
	if err := r.config.Adopt(identity.Handoff{ServerURL: r.config.ServerURL, SourceID: r.config.ServerID, ServerID: server, Secret: secret}); err != nil {
		log.Error().Err(err).Msg("Failed to save the new server identity. This host still stores it.")
	}
	return nil
}

// isNoClaim reports whether Alpacon itself answered that there is no claim. Another
// 404 can come from a proxy in front of it, and passes.
func isNoClaim(err error) bool {
	refusal, ok := errors.AsType[*runner.HandshakeError](err)
	return ok && refusal.StatusCode == http.StatusNotFound && refusal.Code == "api_not_found"
}

func shortID(id string) string {
	short, _, _ := strings.Cut(id, "-")
	return short
}
