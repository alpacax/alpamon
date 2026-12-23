package runner

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/alpacax/alpamon/v2/internal/planstep"
	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/rs/zerolog/log"
)

// chunkDeliveryGrace is added to a chunk's ctx deadline to get its expiry:
// enough for last-second output, short enough to drop stale chunks.
const chunkDeliveryGrace = 5 * time.Minute

const (
	// maxChunksPerCommand mirrors the server's COMMAND_CHUNK_MAX_COUNT default; it drops
	// every chunk from this seq on yet answers 204, and fin still carries the audit copy.
	maxChunksPerCommand = 10000
	// maxChunkBytesPerCommand keeps the server's per-command storage at its pre-32 KiB bound (10000 x 4 KiB).
	maxChunkBytesPerCommand = 40 * 1024 * 1024
)

// CommandDispatcher interface to avoid circular import with executor package
type CommandDispatcher interface {
	Execute(ctx context.Context, command string, args *common.CommandArgs) (int, string, error)
	HasHandler(command string) bool
}

// CommandRunner executes commands received from the server
type CommandRunner struct {
	name       string
	command    protocol.Command
	wsClient   *WebsocketClient
	apiSession *scheduler.Session
	data       protocol.CommandData
	dispatcher CommandDispatcher
	postChunk  func(ctx context.Context, url string, chunk *protocol.CommandChunk, priority int, expiry time.Time) // nil posts to scheduler.Rqueue

	finishCancellation func() (bool, []int)

	// workSessions admits commands attributed to a Work Session; with none,
	// governed commands are refused.
	workSessions *WorkSessionRegistry
	planStep     *planStepAdmission
	// grant belongs to the connection that delivered the command, nil when the
	// installation is not protected. Nothing starts after it ended.
	grant *agentlease.Grant
}

func NewCommandRunner(wsClient *WebsocketClient, apiSession *scheduler.Session, command protocol.Command, data protocol.CommandData, dispatcher CommandDispatcher) *CommandRunner {
	var name string
	if command.ID != "" {
		name = fmt.Sprintf("CommandRunner-%s", strings.Split(command.ID, "-")[0])
	}

	return &CommandRunner{
		name:       name,
		command:    command,
		data:       data,
		wsClient:   wsClient,
		apiSession: apiSession,
		dispatcher: dispatcher,
	}
}

// newChunkCallback returns nil when there is no command ID; it takes ctx per
// call because capturing one here would lose the handler's deadline.
func (cr *CommandRunner) newChunkCallback() func(ctx context.Context, content string) {
	if cr.command.ID == "" {
		return nil
	}

	chunkURL := fmt.Sprintf(eventCommandChunkURL, cr.command.ID)
	post := cr.postChunk
	if post == nil {
		post = scheduler.Rqueue.PostChunk
	}
	// Runner owns seq so chunks across shell operators share one series.
	var seq int
	var sentBytes int
	var capped bool
	return func(ctx context.Context, content string) {
		if capped {
			return
		}
		if seq >= maxChunksPerCommand || sentBytes+len(content) > maxChunkBytesPerCommand {
			capped = true
			log.Warn().Str("command", cr.command.ID).Msgf("Chunk cap of %d chunks or %d bytes reached; later output is not streamed and the final result keeps only the head and tail of the output", maxChunksPerCommand, maxChunkBytesPerCommand)
			return
		}
		sentBytes += len(content)
		// Advance seq before Post so it stays monotonic even if Post
		// panics; a reused seq would collide server-side on (command, seq).
		s := seq
		seq++
		var expiry time.Time
		if deadline, ok := ctx.Deadline(); ok {
			expiry = deadline.Add(chunkDeliveryGrace)
		}
		post(ctx, chunkURL, &protocol.CommandChunk{
			Seq:     s,
			Content: content,
		}, 10, expiry)
	}
}

func (cr *CommandRunner) Run(ctx context.Context) error {
	var exitCode int
	var result string
	if cr.planStep != nil {
		exitCode = 1
	}
	reportFinish := cr.command.ID != ""
	planStepFinished := false
	start := time.Now()

	defer func() {
		var cancelled bool
		var survivors []int
		if reportFinish && cr.planStep != nil && !cr.planStep.consumed {
			reportFinish = cr.planStep.canReportFailure(ctx, cr.wsClient)
		}
		if cr.planStep != nil && !planStepFinished && ctx.Err() != nil {
			commandcancel.FromContext(ctx).Observe()
		}
		if cr.finishCancellation != nil {
			cancelled, survivors = cr.finishCancellation()
		}
		if reportFinish {
			finURL := fmt.Sprintf(eventCommandFinURL, cr.command.ID)
			payload := protocol.NewCommandResponse(exitCode == 0, result, time.Since(start).Seconds(), exitCode)
			payload.Cancelled, payload.Survivors = cancelled, survivors
			// Best-effort hint only (retries and concurrent reporters can
			// still race); server must reassemble via seq.
			scheduler.Rqueue.Post(finURL, payload, 11, time.Time{})
			if cr.planStep != nil && planStepFinished {
				cr.planStep.recordExit(cr.wsClient.ctxManager.Root(), exitCode)
			}
		}
	}()

	log.Debug().Msgf("Received command: %s > %s", cr.command.Shell, cr.command.Line)

	// Check if context is already cancelled before starting
	select {
	case <-ctx.Done():
		commandcancel.FromContext(ctx).Observe()
		result = fmt.Sprintf("Command cancelled before execution: %v", ctx.Err())
		exitCode = 1
		return fmt.Errorf("command failed with exit code %d: %s", exitCode, result)
	default:
	}

	// Check if dispatcher is available
	if cr.dispatcher == nil {
		exitCode = 1
		result = "Internal error: dispatcher not initialized"
		return nil
	}

	// Check caller env before admission, file opening or process start.
	// Only internal is exempt; new lanes are checked by default.
	if cr.command.Shell != "internal" && commandEnvRefused(cr.command.Env) {
		log.Warn().
			Str("command_id", cr.command.ID).
			Msg("Refused command environment")
		exitCode = 1
		result = commandEnvRefusedResult
		return nil
	}

	if cr.planStep != nil {
		credentials, err := cr.planStep.resolveIdentity(cr.command.User, cr.command.Group)
		if err != nil || credentials == nil {
			log.Warn().Err(err).Msg("Unable to apply plan-step credentials.")
			exitCode = 1
			result = "plan_step execution identity unavailable"
			return nil
		}
		ctx = common.WithCommandCredentials(ctx, credentials)
	}

	ctx, releaseWorkSession, refusal := cr.admitWorkSession(ctx)
	if refusal != nil {
		exitCode = 1
		result = fmt.Sprintf("Refused: %v.", refusal)
		return nil
	}
	defer releaseWorkSession()

	var command string
	var args *common.CommandArgs

	switch cr.command.Shell {
	case "internal":
		fields := strings.Fields(cr.command.Line)
		if len(fields) == 0 {
			exitCode = 1
			result = "No command provided"
			return nil
		}
		command = fields[0]
		args = cr.data.ToArgs()
		if args != nil {
			args.CommandID = cr.command.ID
		}
	case "system":
		command = common.ShellCmd.String()
		args = &common.CommandArgs{
			CommandID:     cr.command.ID,
			Command:       cr.command.Line,
			Username:      cr.command.User,
			Groupname:     cr.command.Group,
			Env:           cr.command.Env,
			AllowSh:       cr.command.AllowSh,
			SingleStart:   cr.planStep != nil,
			ChunkCallback: cr.newChunkCallback(),
		}
	case "file":
		// The structured payload in Data is the instruction; Line only renders
		// it for humans. Nothing runs until the file's digest matches.
		fileArgs, refusal := cr.prepareFileCommand(ctx)
		if refusal != nil {
			if errors.Is(refusal.err, context.Canceled) {
				commandcancel.FromContext(ctx).Observe()
			}
			event := log.Warn().
				Str("command_id", cr.command.ID).
				Str("code", refusal.code).
				Err(refusal.err)
			// Only the local log learns what the file hashed to; the result
			// string the requester reads must not carry it.
			var mismatch *hashMismatchError
			if errors.As(refusal.err, &mismatch) {
				event = event.Str("observed_digest", mismatch.Observed())
			}
			event.Msg("Refused file command")
			exitCode = 1
			result = refusal.String()
			return nil
		}
		defer func() { _ = fileArgs.VerifiedFile.Close() }()
		command = common.ExecFile.String()
		args = fileArgs
	default:
		exitCode = 1
		result = "Invalid command shell argument."
		return nil
	}

	// Check if handler exists for the command
	if !cr.dispatcher.HasHandler(command) {
		exitCode = 1
		result = fmt.Sprintf("Unknown command: %s", command)
		return nil
	}

	if cr.planStep != nil {
		startCtx, err := cr.planStep.admit(ctx, cr.apiSession, cr.command.ID)
		if errors.Is(err, planstep.ErrConsumed) {
			// Only the original delivery can report the execution outcome.
			reportFinish = false
			log.Info().Str("command_id", cr.command.ID).Msg("Ignored consumed plan-step delivery.")
			return nil
		}
		if errors.Is(err, planstep.ErrNonceConflict) {
			reportFinish = false
			cr.wsClient.rejectCommand(cr.command.ID, planstep.ErrNonceConflict.Error(), "")
			return nil
		}
		if err != nil {
			exitCode = 1
			result = err.Error()
			return nil
		}
		ctx = startCtx
		if cr.grant != nil {
			repeated, err := journalCommand(cr.wsClient.journal, cr.grant, cr.command.ID)
			if repeated {
				reportFinish = false
				log.Warn().Str("command_id", cr.command.ID).Msg("Ignored a repeated command.")
				return nil
			}
			if err != nil {
				exitCode = 1
				result = err.Error()
				return nil
			}
		}
	}
	if !cr.grant.Live() {
		log.Warn().Str("command_id", cr.command.ID).Msg("Refused a command whose connection ended before it started.")
		exitCode = 1
		result = errGrantEnded.Error()
		return nil
	}
	ctx = startWhileLive(ctx, cr.grant)

	log.Debug().Msgf("Executing %s command: %s", cr.command.Shell, command)

	var planStepStarted bool
	if cr.planStep != nil {
		observe := common.ProcessObserverFromContext(ctx)
		ctx = common.WithProcessObserver(ctx, func(commandID string, pid int) {
			planStepStarted = true
			if observe != nil {
				observe(commandID, pid)
			}
		})
	}
	var err error
	exitCode, result, err = cr.dispatcher.Execute(ctx, command, args)
	planStepFinished = planStepStarted
	if errors.Is(err, context.Canceled) || errors.Is(err, commandcancel.ErrCancelled) {
		commandcancel.FromContext(ctx).Observe()
	}
	if err != nil {
		log.Error().Err(err).Str("command", command).Msg("Command execution failed")
	}

	return nil
}

// admitWorkSession admits a command attributed to a Work Session, binding
// it to the session in the returned context. An error means the command
// must not start.
func (cr *CommandRunner) admitWorkSession(ctx context.Context) (context.Context, func(), error) {
	ws, err := cr.command.WorkSession(&cr.data)
	if err != nil {
		log.Warn().Err(err).Str("command_id", cr.command.ID).Msg("Refused a command with invalid work session attribution")
		return ctx, nil, errWorkSessionAttribution
	}
	if ws.ID == "" {
		return ctx, func() {}, nil
	}
	if cr.workSessions == nil {
		err = errWorkSessionNoRegistry
	}
	var release func()
	if err == nil {
		release, err = cr.workSessions.admit(ctx, ws, cr.command.ID)
	}
	if err != nil {
		log.Info().Err(err).Str("command_id", cr.command.ID).Str("work_session_id", ws.ID).Msg("Refused a work session command")
		return ctx, nil, err
	}
	binding := &workSessionBinding{registry: cr.workSessions, attribution: ws}
	ctx = withWorkSession(ctx, binding)
	ctx = common.WithProcessStartGuard(ctx, binding.beginProcessStart)
	admittedCommandID := cr.command.ID
	return common.WithProcessObserver(ctx, func(commandID string, pid int) {
		if commandID == "" {
			commandID = admittedCommandID
		}
		binding.registry.trackProcessAt(ws, ownedKindCommand, commandID, pid)
	}), release, nil
}
