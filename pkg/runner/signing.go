package runner

import (
	"errors"
	"fmt"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/signing"
	"github.com/rs/zerolog/log"
)

// Rejection reasons sent to the server via the reject endpoint.
const (
	rejectReasonUnsigned          = "unsigned_command"
	rejectReasonKeyUnavailable    = "key_unavailable"
	rejectReasonInvalidSignature  = "invalid_signature"
	rejectReasonSignatureMismatch = "signature_mismatch"
)

const (
	verificationVerified          verificationOutcome = "verified"
	verificationUnsigned          verificationOutcome = "unsigned"
	verificationKeyUnavailable    verificationOutcome = "key_unavailable"
	verificationInvalidSignature  verificationOutcome = "invalid_signature"
	verificationSignatureMismatch verificationOutcome = "signature_mismatch"
	verificationSkipped           verificationOutcome = "skipped"
)

type verificationOutcome string

type commandVerificationReport struct {
	Outcome verificationOutcome `json:"verification_outcome,omitempty"`
	Reason  string              `json:"reason,omitempty"`
}

// rejectionError pairs a user-facing reason (sent to server) with an internal
// error (logged locally). This avoids leaking implementation details into the
// reject payload while preserving full diagnostics in logs.
type rejectionError struct {
	reason string // fixed string for the server
	err    error  // detailed error for local logging
}

func (r *rejectionError) Error() string { return r.reason }
func (r *rejectionError) Unwrap() error { return r.err }

func newRejection(reason string, err error) *rejectionError {
	return &rejectionError{reason: reason, err: err}
}

// enforcesSignature reports whether a verification failure requires rejection.
// A file command's line only renders its structured payload, so the payload
// requires signature verification in every signing mode.
func (wc *WebsocketClient) enforcesSignature(cmd *protocol.Command) bool {
	return wc.signingMode == "enforce" || cmd.Shell == "file"
}

// verifyCommandSignature returns the Ed25519 verification outcome and an error
// when signature policy requires rejection. Internal commands skip verification.
// Monitor-mode failures that allow execution log a local warning.
func (wc *WebsocketClient) verifyCommandSignature(cmd *protocol.Command) (verificationOutcome, error) {
	// Internal commands bypass verification (no signature expected)
	if cmd.Shell == "internal" {
		return verificationSkipped, nil
	}

	// No signature: unsigned command
	if cmd.Signature == "" {
		if wc.enforcesSignature(cmd) {
			return verificationUnsigned, newRejection(rejectReasonUnsigned,
				errors.New("missing signature on a command that requires one"))
		}
		log.Warn().Str("command_id", cmd.ID).Msg("Command has no signature (unsigned).")
		return verificationUnsigned, nil
	}

	// Resolve public key using key_id from the command
	var pubKey []byte
	var err error

	if cmd.KeyID != "" {
		pubKey, err = wc.keyManager.GetPublicKeyForKID(cmd.KeyID)
	} else {
		pubKey, err = wc.keyManager.GetPublicKey()
	}

	if err != nil {
		if wc.enforcesSignature(cmd) {
			return verificationKeyUnavailable, newRejection(rejectReasonKeyUnavailable,
				fmt.Errorf("public key unavailable: %w", err))
		}
		log.Warn().Err(err).Str("command_id", cmd.ID).
			Msg("Public key unavailable, executing without verification.")
		return verificationKeyUnavailable, nil
	}

	// Verify signature
	err = signing.VerifyCommand(cmd, wc.serverID, pubKey)
	if err == nil {
		log.Debug().Str("command_id", cmd.ID).Msg("Command signature verified.")
		return verificationVerified, nil
	}

	mismatch := errors.Is(err, signing.ErrSignatureMismatch)
	// Commands without key_id use TTL-based cache via GetPublicKey(). During
	// key rotation the cached key may be stale but not yet expired, causing a
	// mismatch. Retry once with an unconditional refresh (env-scoped, no
	// relay-provided key_id) to pick up the rotated key immediately.
	if cmd.KeyID == "" && mismatch {
		if refreshedKey, refreshErr := wc.keyManager.RefreshAndGet(); refreshErr == nil {
			if signing.VerifyCommand(cmd, wc.serverID, refreshedKey) == nil {
				log.Debug().Str("command_id", cmd.ID).
					Msg("Command signature verified after key refresh.")
				return verificationVerified, nil
			}
		}
	}

	outcome, reason := verificationInvalidSignature, rejectReasonInvalidSignature
	if mismatch {
		outcome, reason = verificationSignatureMismatch, rejectReasonSignatureMismatch
	}
	if wc.enforcesSignature(cmd) {
		return outcome, newRejection(reason, err)
	}
	log.Warn().Err(err).Str("command_id", cmd.ID).
		Msg("Signature verification failed, executing in monitor mode.")
	return outcome, nil
}

// rejectCommand reports a refusal. An empty outcome is used for admission failures after verification.
func (wc *WebsocketClient) rejectCommand(commandID string, reason string, outcome verificationOutcome) {
	scheduler.Rqueue.Post(
		fmt.Sprintf(eventCommandRejectURL, commandID),
		commandVerificationReport{Outcome: outcome, Reason: reason},
		10,
		time.Time{},
	)
}
