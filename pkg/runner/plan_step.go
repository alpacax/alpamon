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

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/alpacax/alpamon/v2/internal/planstep"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/signing"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
)

const planStepStoreRetryInterval = time.Minute

var localPlanStepStore = newPlanStepStoreGetter(func(replacement bool) (*planstep.Store, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return planstep.Open(ctx, filepath.Join(utils.DataDir(), "plan-step-nonces.sqlite3"),
		config.GlobalSettings.ID, planSignerEnvironment(), replacement)
}, time.Now)

func newPlanStepStoreGetter(open func(replacement bool) (*planstep.Store, error), now func() time.Time) func() *planstep.Store {
	var mu sync.Mutex
	var store *planstep.Store
	var nextAttempt time.Time
	var replacement bool
	return func() *planstep.Store {
		mu.Lock()
		defer mu.Unlock()
		if store != nil {
			if store.Current() {
				return store
			}
			_ = store.Close()
			store = nil
			replacement = true
		}
		if now().Before(nextAttempt) {
			return nil
		}
		opened, err := open(replacement)
		if err != nil {
			nextAttempt = now().Add(planStepStoreRetryInterval)
			log.Warn().Err(err).Msg("Plan-step admission store unavailable.")
			return nil
		}
		replacement = false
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

var capabilityRefresh = make(chan struct{}, 1)

func notifyCapabilityRefresh() {
	select {
	case capabilityRefresh <- struct{}{}:
	default:
	}
}

func (wc *WebsocketClient) monitorPlanStepCapabilities(ctx context.Context) {
	ticker := time.NewTicker(planStepStoreRetryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			store := localPlanStepStore()
			publishServerData(ctx, wc.apiSession, store != nil && store.AwaitingServerTime())
			continue
		case <-capabilityRefresh:
		}
		publishServerData(ctx, wc.apiSession, false)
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
	for _, field := range []string{"grant", "format", "nonce", "previous_nonce", "plan_digest", "step_index", "enrollment_id", "signer_environment", "issued_at", "expires_at", "workspace_id", "requester_id"} {
		if _, ok := fields[field]; ok {
			return true
		}
	}
	return false
}

func (wc *WebsocketClient) handlePlanStep(raw []byte) {
	if wc.keyManager == nil {
		return
	}
	grant, err := signing.VerifyPlanStep(raw, wc.serverID,
		planSignerEnvironment(), wc.keyManager.GetPublicKeyForKID)
	if err != nil {
		// An unverified grant cannot authorize nonce consumption or a response for its command ID.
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
	wc.dispatchPlanStep(grant, revision, nonce, fileExecCompiled)
}

func (wc *WebsocketClient) dispatchPlanStep(grant *signing.PlanStepGrant, revision uint64, nonce []byte, fileAvailable bool) {
	admission := &planStepAdmission{
		resolveIdentity: wc.planStepIdentity,
		claim: planstep.Claim{
			Enrollment: grant.EnrollmentID, Nonce: nonce, CommandID: grant.CommandID,
			IssuedAt: grant.IssuedAt, ExpiresAt: grant.ExpiresAt, SessionExpiresAt: grant.WorkSessionExpiresAt,
		},
	}
	if grant := wc.deliveredUnder; grant != nil {
		admission.journal = func() (bool, error) { return wc.journalCommand(grant, admission.claim.CommandID) }
	}
	if admission.resolveIdentity == nil {
		if !planStepConfigured() {
			wc.refusePlanStep(admission, "plan_step execution identity unavailable")
			return
		}
		admission.resolveIdentity = resolvePlanStepIdentity
	}
	if grant.Shell == "file" && !fileAvailable {
		wc.refusePlanStep(admission, "file_exec unavailable")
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

func (wc *WebsocketClient) refusePlanStep(p *planStepAdmission, reason string) {
	wc.queuePlanStepRefusal(func() {
		if p.canReportFailure(context.Background(), wc) {
			wc.rejectCommand(p.claim.CommandID, reason, "")
		}
	})
}

func (wc *WebsocketClient) queuePlanStepRefusal(report func()) bool {
	wc.planStepRefusalMu.Lock()
	defer wc.planStepRefusalMu.Unlock()
	if wc.planStepRefusals == nil {
		queue := make(chan func(), 32)
		wc.planStepRefusals = queue
		safego.Go("plan-step refusals", func() {
			for {
				wc.planStepRefusalMu.Lock()
				select {
				case next := <-queue:
					wc.planStepRefusalMu.Unlock()
					func() {
						defer safego.Recover("plan-step refusal", nil)
						next()
					}()
				default:
					wc.planStepRefusals = nil
					wc.planStepRefusalMu.Unlock()
					return
				}
			}
		}, nil)
	}
	select {
	case wc.planStepRefusals <- report:
		return true
	default:
		return false
	}
}

type planStepIdentityResolver func(username, group string) (*syscall.SysProcAttr, error)

func resolvePlanStepIdentity(username, group string) (*syscall.SysProcAttr, error) {
	identity, err := utils.DemoteExactGroup(username, group)
	if err != nil || identity == nil {
		return nil, err
	}
	return identity.SysProcAttr, nil
}

type planStepAdmission struct {
	store           *planstep.Store
	claim           planstep.Claim
	resolveIdentity planStepIdentityResolver
	// journal records the command once its nonce is consumed, nil when not protected.
	journal   func() (ignore bool, err error)
	consumed  bool
	attempted bool
}

// consume uses up the nonce and records the command, before any answer to it. A
// command that must not be answered is reported as consumed.
func (p *planStepAdmission) consume(ctx context.Context) (time.Time, error) {
	if p.store == nil {
		p.store = localPlanStepStore()
	}
	if p.store == nil {
		return time.Time{}, errors.New("plan_step store unavailable")
	}
	burnCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	deadline, err := p.store.Consume(burnCtx, p.claim)
	notifyCapabilityRefresh()
	if p.journal == nil || err != nil && !committedRefusal(err) {
		return deadline, err
	}
	ignore, journalErr := p.journal()
	if ignore {
		return time.Time{}, planstep.ErrConsumed
	}
	if err == nil {
		err = journalErr
	}
	return deadline, err
}

func (p *planStepAdmission) canReportFailure(ctx context.Context, wc *WebsocketClient) bool {
	if p.attempted {
		return false
	}
	_, err := p.consume(ctx)
	switch {
	case err == nil || committedRefusal(err):
		p.consumed = true
		return true
	case errors.Is(err, planstep.ErrNonceConflict):
		wc.rejectCommand(p.claim.CommandID, planstep.ErrNonceConflict.Error(), "")
	case errors.Is(err, planstep.ErrConsumed):
		log.Info().Str("command_id", p.claim.CommandID).Msg("Ignored consumed plan-step delivery.")
	default:
		log.Warn().Err(err).Msg("Plan-step result attribution unavailable.")
	}
	return false
}

// committedRefusal reports whether err refuses a plan step whose nonce was consumed.
func committedRefusal(err error) bool {
	return errors.Is(err, planstep.ErrQuarantine) || errors.Is(err, planstep.ErrClock) || errors.Is(err, planstep.ErrExpired) ||
		errors.Is(err, errNotRecorded) || errors.Is(err, errNoRecord) || errors.Is(err, errGrantEnded)
}

func (p *planStepAdmission) recordExit(ctx context.Context, exitCode int) {
	if !p.store.Current() {
		log.Warn().Str("command_id", p.claim.CommandID).Msg("Unable to record plan-step exit code.")
		return
	}
	err := retryPlanStepExit(ctx, time.Unix(p.claim.SessionExpiresAt, 0), func(ctx context.Context) error {
		return p.store.RecordExit(ctx, p.claim, exitCode)
	})
	if err != nil {
		log.Warn().Err(err).Str("command_id", p.claim.CommandID).Msg("Unable to record plan-step exit code.")
	}
}

func retryPlanStepExit(ctx context.Context, expiry time.Time, write func(context.Context) error) error {
	expiry = time.Now().Add(min(time.Until(expiry), 30*time.Second))
	lastErr := context.DeadlineExceeded
	for delay := time.Second; ctx.Err() == nil && time.Now().Before(expiry); delay = min(2*delay, 30*time.Second) {
		attempt, cancel := context.WithTimeout(ctx, min(time.Until(expiry), 2*time.Second))
		lastErr = write(attempt)
		cancel()
		if lastErr == nil {
			return nil
		}
		timer := time.NewTimer(min(delay, time.Until(expiry)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return lastErr
}

func (p *planStepAdmission) admit(ctx context.Context, session *scheduler.Session, commandID string) (context.Context, error) {
	workSessionGuard := common.ProcessStartGuardFromContext(ctx)
	if workSessionGuard == nil || session == nil || session.Client == nil {
		return ctx, errors.New("plan_step admission unavailable")
	}
	if !planStepCanSetIdentity() {
		return ctx, errors.New("plan_step execution identity unavailable")
	}
	p.attempted = true
	deadline, err := p.consume(ctx)
	p.consumed = err == nil || committedRefusal(err)
	if p.consumed && ctx.Err() != nil {
		commandcancel.FromContext(ctx).Observe()
		return ctx, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, planstep.ErrConsumed) || errors.Is(err, planstep.ErrNonceConflict) || committedRefusal(err) {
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
	_, status, _, err := ackSession.PostWithContext(ctx, fmt.Sprintf(eventCommandAckURL, commandID),
		commandVerificationReport{Outcome: verificationVerified}, 10*time.Second)
	if err != nil || status < http.StatusOK || status >= http.StatusMultipleChoices {
		return ctx, errors.New("plan_step acknowledgement failed")
	}
	expiresAt := p.claim.ExpiresAt
	ctx = common.WithProcessLaunchCheck(ctx, func() error {
		return checkPlanStepExpiry(time.Now(), deadline, expiresAt)
	})
	return common.WithProcessStartGuard(ctx, planStepStartGuard(workSessionGuard, func() (int64, error) {
		return p.store.CheckStart(ctx, deadline, p.claim.IssuedAt, expiresAt)
	}, deadline, expiresAt, func(now, expiry int64) error {
		if !p.store.Current() {
			return errors.New("plan_step store unavailable")
		}
		return p.store.CheckLatestFloor(now, expiry)
	})), nil
}

func planStepStartGuard(workSessionGuard func() (func(), error), checkStart func() (int64, error), deadline time.Time, expiresAt int64, checkFloor func(int64, int64) error) func() (func(), error) {
	var startAttempted atomic.Bool
	return func() (func(), error) {
		if !startAttempted.CompareAndSwap(false, true) {
			return nil, planstep.ErrConsumed
		}
		earliest, err := checkStart()
		if err != nil {
			return nil, err
		}
		release, err := workSessionGuard()
		if err != nil {
			return nil, err
		}
		now := time.Now()
		if err := checkFloor(now.Unix(), expiresAt); err != nil {
			release()
			return nil, err
		}
		if now.Unix() < earliest {
			release()
			return nil, planstep.ErrClock
		}
		if err := checkPlanStepExpiry(now, deadline, expiresAt); err != nil {
			release()
			return nil, err
		}
		return release, nil
	}
}

func checkPlanStepExpiry(now, deadline time.Time, expiresAt int64) error {
	if !now.Before(deadline) || now.Unix() >= expiresAt {
		return planstep.ErrExpired
	}
	return nil
}
