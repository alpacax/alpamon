package runner

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/internal/planstep"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/signing"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
)

var localPlanStepStore = sync.OnceValue(func() *planstep.Store {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	store, err := planstep.Open(ctx, filepath.Join(utils.DataDir(), "plan-step-nonces.sqlite3"),
		config.GlobalSettings.ID, planSignerEnvironment())
	if err != nil {
		log.Warn().Err(err).Msg("Plan-step admission store unavailable.")
		return nil
	}
	return store
})

// ResolveAuthEnv represents the production scope by omitting the auth header.
func planSignerEnvironment() string {
	if environment := signing.ResolveAuthEnv(config.GlobalSettings.ServerURL); environment != "" {
		return environment
	}
	return "prod"
}

func (wc *WebsocketClient) prunePlanStepNonces(ctx context.Context) {
	if !planStepConfigured() {
		return
	}
	store := localPlanStepStore()
	if store == nil {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	ready := store.CanAdmit(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := store.Prune(ctx); err != nil && ctx.Err() == nil {
				log.Warn().Err(err).Msg("Plan-step nonce cleanup failed.")
			}
			current := store.CanAdmit(ctx)
			if current != ready && ctx.Err() == nil && wc.apiSession != nil && scheduler.Rqueue != nil {
				ready = syncServerData(wc.apiSession)
			}
		}
	}
}

func hasPlanStepFields(message []byte) bool {
	var envelope map[string]json.RawMessage
	if json.Unmarshal(message, &envelope) != nil {
		return true
	}
	if hasGrantFields(envelope) {
		return true
	}
	var command map[string]json.RawMessage
	return json.Unmarshal(envelope["command"], &command) == nil && hasGrantFields(command)
}

func hasGrantFields(fields map[string]json.RawMessage) bool {
	for _, field := range []string{"grant", "format", "nonce", "plan_digest", "step_index", "enrollment_id", "signer_environment", "issued_at", "expires_at", "workspace_id", "requester_id"} {
		if _, ok := fields[field]; ok {
			return true
		}
	}
	return false
}

func (wc *WebsocketClient) handlePlanStep(raw []byte) {
	if wc.dispatcher == nil || wc.keyManager == nil {
		return
	}
	grant, err := signing.VerifyPlanStep(raw, wc.serverID,
		planSignerEnvironment(), wc.keyManager.GetPublicKeyForKID)
	if err != nil {
		log.Warn().Err(err).Msg("Refused plan_step.")
		return
	}
	resolveIdentity := wc.planStepIdentity
	if resolveIdentity == nil {
		if !planStepConfigured() {
			wc.rejectCommand(grant.CommandID, "plan_step execution identity unavailable")
			return
		}
		resolveIdentity = resolvePlanStepIdentity
	}
	store := localPlanStepStore()
	if store == nil {
		return
	}
	if grant.Shell == "file" && !fileExecCompiled {
		wc.rejectCommand(grant.CommandID, "file_exec unavailable")
		return
	}
	revision, err := strconv.ParseUint(grant.WorkSessionRevision, 10, 64)
	if err != nil {
		return
	}
	nonce, err := base64.RawURLEncoding.Strict().DecodeString(grant.Nonce)
	if err != nil {
		return
	}
	command := protocol.Command{
		ID: grant.CommandID, Shell: grant.Shell, Line: grant.Line,
		User: grant.Username, Group: grant.GroupName, Env: grant.Env,
		AllowSh: grant.AllowSh, Data: grant.Data,
		WorkSessionID: grant.WorkSessionID, WorkSessionRevision: protocol.Uint64String(revision),
		WorkSessionExpiresAt: time.Unix(grant.WorkSessionExpiresAt, 0).UTC().Format(time.RFC3339),
	}
	wc.submitCommand(command, protocol.CommandData{}, &planStepAdmission{
		store: store, resolveIdentity: resolveIdentity,
		claim: planstep.Claim{Enrollment: grant.EnrollmentID, Nonce: nonce,
			IssuedAt: grant.IssuedAt, ExpiresAt: grant.ExpiresAt},
	})
}

type planStepIdentityResolver func(username, group string) (*syscall.SysProcAttr, error)

func resolvePlanStepIdentity(username, group string) (*syscall.SysProcAttr, error) {
	identity, err := utils.Demote(username, group, utils.DemoteOptions{ValidateGroup: true})
	if err != nil || identity == nil {
		return nil, err
	}
	return identity.SysProcAttr, nil
}

type planStepAdmission struct {
	store           *planstep.Store
	claim           planstep.Claim
	resolveIdentity planStepIdentityResolver
}

func (p *planStepAdmission) admit(ctx context.Context, session *scheduler.Session, commandID string) (context.Context, error) {
	workSessionGuard := common.ProcessStartGuardFromContext(ctx)
	if workSessionGuard == nil || session == nil || session.Client == nil {
		return ctx, errors.New("plan_step admission unavailable")
	}
	deadline, err := p.store.Consume(ctx, p.claim)
	if err != nil {
		if errors.Is(err, planstep.ErrConsumed) || errors.Is(err, planstep.ErrClock) ||
			errors.Is(err, planstep.ErrQuarantine) || errors.Is(err, planstep.ErrExpired) {
			return ctx, err
		}
		log.Warn().Err(err).Msg("Plan-step consumption failed.")
		return ctx, errors.New("plan_step consumption failed")
	}
	ackSession := *session
	ackClient := *session.Client
	ackClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	ackSession.Client = &ackClient
	_, status, _, err := ackSession.PostWithContext(ctx, fmt.Sprintf(eventCommandAckURL, commandID), nil, 10*time.Second)
	if err != nil || status < http.StatusOK || status >= http.StatusMultipleChoices {
		return ctx, errors.New("plan_step acknowledgement failed")
	}
	var startAttempted atomic.Bool
	return common.WithProcessStartGuard(ctx, func() (func(), error) {
		if !startAttempted.CompareAndSwap(false, true) {
			return nil, planstep.ErrConsumed
		}
		release, err := workSessionGuard()
		if err != nil {
			return nil, err
		}
		if err := p.store.CheckStart(ctx, deadline, p.claim.IssuedAt, p.claim.ExpiresAt); err != nil {
			release()
			return nil, err
		}
		return release, nil
	}), nil
}
