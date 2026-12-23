package primary

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"net/http"

	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/runner"
)

// ErrNoClaim means that the server knows no claim of this installation.
var ErrNoClaim = errors.New("this installation has no claim")

// Claim is what the console of this host can show about its claim.
type Claim struct {
	State string
	// Code is empty when the server does not accept a code for this claim now.
	Code string
}

// PublishCode publishes a new code for the claim that key made, and returns it once
// the server accepted it. A code lasts ten minutes and replaces the one before.
func (r *Runtime) PublishCode(ctx context.Context, binding identity.Binding, key identity.Key) (Claim, error) {
	if binding.CaseID == "" {
		status, err := r.claimStatus(ctx, binding, key, "")
		if err != nil {
			return Claim{}, claimError(err)
		}
		if status.state != "pending" {
			return Claim{State: status.state}, nil
		}
		binding.CaseID = status.caseID
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return Claim{}, err
	}
	status, err := r.claimStatus(ctx, binding, key, codeDigest(raw))
	if refusal, ok := errors.AsType[*runner.HandshakeError](err); ok && refusal.StatusCode == http.StatusConflict && refusal.Code == "clone_identity_changed" {
		// Another claim key, or a claim that is decided. The state tells which.
		status, err = r.claimStatus(ctx, binding, key, "")
		if refusal, ok := errors.AsType[*runner.HandshakeError](err); ok && refusal.StatusCode == http.StatusConflict {
			return Claim{State: "pending"}, nil
		}
		return Claim{State: status.state}, claimError(err)
	}
	if err != nil {
		return Claim{}, claimError(err)
	}
	if status.state != "pending" {
		return Claim{State: status.state}, nil
	}
	return Claim{State: status.state, Code: formatCode(raw)}, nil
}

func claimError(err error) error {
	if refusal, ok := errors.AsType[*runner.HandshakeError](err); ok && refusal.StatusCode == http.StatusNotFound {
		return ErrNoClaim
	}
	return err
}

func codeDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// formatCode writes 16 bytes as 26 letters and digits in groups of 5-5-5-5-6.
func formatCode(raw []byte) string {
	text := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	return text[:5] + "-" + text[5:10] + "-" + text[10:15] + "-" + text[15:20] + "-" + text[20:]
}
