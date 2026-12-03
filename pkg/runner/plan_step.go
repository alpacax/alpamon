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

const planStepStoreRetryInterval = time.Minute

var localPlanStepStore = newPlanStepStoreGetter(func() (*planstep.Store, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return planstep.Open(ctx, filepath.Join(utils.DataDir(), "plan-step-nonces.sqlite3"),
		config.GlobalSettings.ID, planSignerEnvironment())
}, time.Now)

func newPlanStepStoreGetter(open func() (*planstep.Store, error), now func() time.Time) func() *planstep.Store {
	var mu sync.Mutex
	var store *planstep.Store
	var nextAttempt time.Time
	return func() *planstep.Store {
		mu.Lock()
		defer mu.Unlock()
		if store != nil {
			return store
		}
		if now().Before(nextAttempt) {
			return nil
		}
		opened, err := open()
		if err != nil {
			nextAttempt = now().Add(planStepStoreRetryInterval)
			log.Warn().Err(err).Msg("Plan-step admission store unavailable.")
			return nil
		}
		store = opened
		return store
	}
}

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
	ticker := time.NewTicker(planStepStoreRetryInterval)
	defer ticker.Stop()
	var advertised bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			advertised = refreshPlanStepStore(ctx, localPlanStepStore(), advertised, func() bool {
				if wc.apiSession == nil || scheduler.Rqueue == nil {
					return advertised
				}
				return syncServerData(wc.apiSession)
			})
		}
	}
}

func refreshPlanStepStore(ctx context.Context, store *planstep.Store, advertised bool, report func() bool) bool {
	ready := false
	if store != nil {
		if err := store.Prune(ctx); err != nil && ctx.Err() == nil {
			log.Warn().Err(err).Msg("Plan-step nonce cleanup failed.")
		}
		ready = store.CanAdmit(ctx)
	}
	if ready != advertised && ctx.Err() == nil {
		return report()
	}
	return advertised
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
	for _, field := range []string{"grant", "format", "nonce", "previous_nonce", "plan_digest", "step_index", "enrollment_id", "signer_environment", "issued_at", "expires_at", "workspace_id", "requester_id"} {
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
	revision, err := strconv.ParseUint(grant.WorkSessionRevision, 10, 64)
	if err != nil {
		return
	}
	nonce, err := base64.RawURLEncoding.Strict().DecodeString(grant.Nonce)
	if err != nil {
		return
	}
	store := localPlanStepStore()
	if store == nil {
		return
	}
	admission := &planStepAdmission{
		store:           store,
		resolveIdentity: wc.planStepIdentity,
		claim: planstep.Claim{
			Enrollment: grant.EnrollmentID, Nonce: nonce, CommandID: grant.CommandID,
			IssuedAt: grant.IssuedAt, ExpiresAt: grant.ExpiresAt, SessionExpiresAt: grant.WorkSessionExpiresAt,
		},
	}
	if admission.resolveIdentity == nil {
		if !planStepConfigured() {
			if admission.canReportFailure(context.Background(), wc) {
				wc.rejectCommand(grant.CommandID, "plan_step execution identity unavailable")
			}
			return
		}
		admission.resolveIdentity = resolvePlanStepIdentity
	}
	if grant.Shell == "file" && !fileExecCompiled {
		if admission.canReportFailure(context.Background(), wc) {
			wc.rejectCommand(grant.CommandID, "file_exec unavailable")
		}
		return
	}
	command := protocol.Command{
		ID: grant.CommandID, Shell: grant.Shell, Line: grant.Line,
		User: grant.Username, Group: grant.GroupName, Env: grant.Env,
		AllowSh: grant.AllowSh, Data: grant.Data,
		WorkSessionID: grant.WorkSessionID, WorkSessionRevision: protocol.Uint64String(revision),
		WorkSessionExpiresAt: time.Unix(grant.WorkSessionExpiresAt, 0).UTC().Format(time.RFC3339),
	}
	wc.submitCommand(command, protocol.CommandData{}, admission)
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
	consumed        bool
}

func (p *planStepAdmission) canReportFailure(ctx context.Context, wc *WebsocketClient) bool {
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	err := p.store.CheckReplay(checkCtx, p.claim)
	switch {
	case err == nil:
		// After the retention window an expired grant has no durable attribution.
		return time.Now().Unix() < p.claim.ExpiresAt
	case errors.Is(err, planstep.ErrNonceConflict):
		wc.rejectCommand(p.claim.CommandID, planstep.ErrNonceConflict.Error())
	case errors.Is(err, planstep.ErrConsumed):
		log.Info().Str("command_id", p.claim.CommandID).Msg("Ignored consumed plan-step delivery.")
	default:
		log.Warn().Err(err).Msg("Plan-step result attribution unavailable.")
	}
	return false
}

func (p *planStepAdmission) recordExit(ctx context.Context, exitCode int) {
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := p.store.RecordExit(recordCtx, p.claim, exitCode); err != nil {
		log.Warn().Err(err).Str("command_id", p.claim.CommandID).Msg("Unable to record plan-step exit code.")
	}
}

func (p *planStepAdmission) admit(ctx context.Context, session *scheduler.Session, commandID string) (context.Context, error) {
	workSessionGuard := common.ProcessStartGuardFromContext(ctx)
	if workSessionGuard == nil || session == nil || session.Client == nil {
		return ctx, errors.New("plan_step admission unavailable")
	}
	if !planStepCanSetIdentity() {
		return ctx, errors.New("plan_step execution identity unavailable")
	}
	deadline, err := p.store.Consume(ctx, p.claim)
	if err != nil {
		if errors.Is(err, planstep.ErrConsumed) || errors.Is(err, planstep.ErrNonceConflict) ||
			errors.Is(err, planstep.ErrClock) ||
			errors.Is(err, planstep.ErrQuarantine) || errors.Is(err, planstep.ErrExpired) {
			return ctx, err
		}
		log.Warn().Err(err).Msg("Plan-step consumption failed.")
		return ctx, errors.New("plan_step consumption failed")
	}
	p.consumed = true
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
	return common.WithProcessStartGuard(ctx, planStepStartGuard(workSessionGuard, func() error {
		return p.store.CheckStart(ctx, deadline, p.claim.IssuedAt, p.claim.ExpiresAt)
	}, deadline, p.claim.ExpiresAt)), nil
}

func planStepStartGuard(workSessionGuard func() (func(), error), checkStart func() error, deadline time.Time, expiresAt int64) func() (func(), error) {
	var startAttempted atomic.Bool
	return func() (func(), error) {
		if !startAttempted.CompareAndSwap(false, true) {
			return nil, planstep.ErrConsumed
		}
		if err := checkStart(); err != nil {
			return nil, err
		}
		release, err := workSessionGuard()
		if err != nil {
			return nil, err
		}
		now := time.Now()
		if !now.Before(deadline) || now.Unix() >= expiresAt {
			release()
			return nil, planstep.ErrExpired
		}
		return release, nil
	}
}
