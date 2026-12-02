package shell

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
)

// ShellHandler handles shell command execution
type ShellHandler struct {
	*common.BaseHandler
}

// NewShellHandler creates a new shell handler
func NewShellHandler(cmdExecutor common.CommandExecutor) *ShellHandler {
	h := &ShellHandler{
		BaseHandler: common.NewBaseHandler(
			common.Shell,
			[]common.CommandType{
				common.ShellCmd,
				common.Exec,
				common.ExecFile,
			},
			cmdExecutor,
		),
	}
	return h
}

// Execute runs the shell command
func (h *ShellHandler) Execute(ctx context.Context, cmd string, args *common.CommandArgs) (int, string, error) {
	if err := validateEnvironment(args.Env); err != nil {
		if args.ChunkCallback != nil {
			args.ChunkCallback(ctx, "alpamon: "+err.Error()+"\n")
		}
		return 1, err.Error(), err
	}
	switch cmd {
	case common.ShellCmd.String(), common.Exec.String():
		return h.handleShellCommand(ctx, args)
	case common.ExecFile.String():
		return h.handleExecFile(ctx, args)
	default:
		return 1, "", fmt.Errorf("unknown shell command: %s", cmd)
	}
}

// Validate checks if the arguments are valid for the command
func (h *ShellHandler) Validate(cmd string, args *common.CommandArgs) error {
	if cmd == common.ExecFile.String() {
		if args.VerifiedFile == nil {
			return fmt.Errorf("verified file descriptor is required")
		}
		if len(args.ExecArgs) == 0 {
			return fmt.Errorf("file execution arguments are required")
		}
	} else if args.Command == "" {
		return fmt.Errorf("shell command is required")
	}
	if args.Groupname == "" {
		return fmt.Errorf("groupname is required")
	}
	return nil
}

// handleShellCommand executes a shell command with support for operators (&&, ||, ;)
func (h *ShellHandler) handleShellCommand(ctx context.Context, args *common.CommandArgs) (int, string, error) {
	command := args.Command
	username := args.Username
	if username == "" {
		username = "root"
	}
	groupname := args.Groupname

	env := args.Env
	if args.SingleStart {
		ctx = common.WithLiteralArguments(ctx)
	}

	timeout := args.Timeout
	if timeout == 0 {
		timeout = common.ShellTimeout
	}

	log.Debug().
		Str("command", command).
		Str("user", username).
		Str("group", groupname).
		Dur("timeout", timeout).
		Bool("allow_sh", args.AllowSh).
		Msg("Executing shell command")

	if args.AllowSh {
		var cmdArgs []string
		if runtime.GOOS == "windows" {
			if unwrapped, ok := unwrapNestedPowerShell(command); ok && !args.SingleStart {
				cmdArgs = unwrapped
			} else {
				shell := utils.DefaultShell()
				cmdArgs = append([]string{shell}, utils.DefaultShellArgs()...)
				cmdArgs = append(cmdArgs, "-Command", command)
			}
		} else {
			cmdArgs = []string{"/bin/sh", "-c", command}
		}
		exitCode, result := h.executeCommand(ctx, cmdArgs, username, groupname, env, timeout, args.CommandID, args.ChunkCallback)
		return exitCode, result, nil
	}

	if args.SingleStart {
		cmdArgs, err := common.SingleStartDirectArgs(command)
		if err != nil {
			return 1, "", err
		}
		exitCode, result := h.executeCommand(ctx, cmdArgs, username, groupname, env, timeout, args.CommandID, args.ChunkCallback)
		return exitCode, result, nil
	}

	// Fallback: direct execution with manual operator parsing
	return h.executeWithOperators(ctx, command, username, groupname, env, timeout, args.CommandID, args.ChunkCallback)
}

// handleExecFile runs a digest-verified entrypoint. The digest check happens in
// the runner before dispatch, so reaching here means the descriptor in
// args.VerifiedFile already matched the approved sha256; all that is left is
// handing that same descriptor to the child. args.ExecArgs already names it by
// its descriptor path, and there is no shell around it.
func (h *ShellHandler) handleExecFile(ctx context.Context, args *common.CommandArgs) (int, string, error) {
	username := args.Username
	if username == "" {
		username = "root"
	}
	groupname := args.Groupname

	timeout := args.Timeout
	if timeout == 0 {
		timeout = common.ShellTimeout
	}

	log.Debug().
		Strs("args", args.ExecArgs).
		Str("user", username).
		Str("group", groupname).
		Dur("timeout", timeout).
		Msg("Executing verified file")

	var pidHook func(pid int)
	var cleanup func()
	if args.CommandID != "" {
		pidHook = func(pid int) {
			cleanup = runner.RegisterCommandPID(pid, args.CommandID, username)
		}
	}

	// Execute folds startup errors into output, so the err return is dropped
	// here for the same reason as executeCommand.
	exitCode, output, _ := h.Executor.ExecFileWithStreamingHook(
		ctx, args.VerifiedFile, args.ExecArgs, username, groupname, args.Env, timeout, args.CommandID, pidHook, args.ChunkCallback,
	)
	if cleanup != nil {
		cleanup()
	}
	return exitCode, output, nil
}

// executeWithOperators handles shell operators (&&, ||, ;). Per-segment output
// (already capped under streaming) is accumulated; under streaming the total is
// capped again so the fin audit copy stays bounded across segments.
func (h *ShellHandler) executeWithOperators(ctx context.Context, command, username, groupname string, env map[string]string, timeout time.Duration, commandID string, chunkCallback func(ctx context.Context, content string)) (int, string, error) {
	spl := strings.Fields(command)
	var currentCmd []string
	var results strings.Builder
	var exitCode int
	streaming := chunkCallback != nil
	chainTimedOut := false

	// One deadline for the whole chain: a per-segment timeout let `a && b && c` run three times the limit.
	ctx, cancel := common.WithHandlerTimeout(ctx, timeout)
	defer cancel()

	// finish appends the single chain-level timeout banner; runSegment has
	// already stripped the banner of each segment the chain deadline killed.
	finish := func(code int) (int, string, error) {
		out := results.String()
		if chainTimedOut {
			code = common.TimeoutExitCode
			out = common.AppendTimeoutBanner(out, timeout)
		}
		if streaming {
			out = utils.TruncateMiddle(out, utils.AuditOutputCap)
		}
		return code, out, nil
	}

	runSegment := func(cmdArgs []string) (int, bool) {
		if ctx.Err() != nil {
			commandcancel.FromContext(ctx).Observe()
			if common.IsTimeout(ctx) {
				chainTimedOut = true
				return common.TimeoutExitCode, false
			}
			// Parent cancellation, not a timeout: this segment never ran,
			// so it failed like exec against a cancelled ctx would.
			return 1, false
		}
		// The chain ctx already carries the timeout as its deadline; a
		// per-segment timeout here would wrap it again and reset the clock.
		code, out := h.executeCommand(ctx, cmdArgs, username, groupname, env, 0, commandID, chunkCallback)
		if code == common.TimeoutExitCode && common.IsTimeout(ctx) {
			chainTimedOut = true
			out = common.StripTimeoutBanner(out)
		}
		results.WriteString(out)
		return code, true
	}

	shouldStop := func(op string, code int, ran bool) bool {
		if !ran {
			return true
		}
		switch op {
		case "&&":
			return code != 0
		case "||":
			return code == 0
		default: // ";"
			return false
		}
	}

	for _, arg := range spl {
		switch arg {
		case "&&", "||", ";":
			if len(currentCmd) == 0 {
				continue
			}
			var ran bool
			exitCode, ran = runSegment(currentCmd)
			currentCmd = nil
			if shouldStop(arg, exitCode, ran) {
				return finish(exitCode)
			}
		default:
			currentCmd = append(currentCmd, arg)
		}
	}

	if len(currentCmd) > 0 {
		exitCode, _ = runSegment(currentCmd)
	}

	return finish(exitCode)
}

// executeCommand registers the child pid with the PAM tracker when commandID
// is set so sudo inside the command is authorized by command_id. Execute
// folds startup errors into output, so the err return is intentionally
// dropped here.
func (h *ShellHandler) executeCommand(ctx context.Context, cmdArgs []string, username, groupname string, env map[string]string, timeout time.Duration, commandID string, chunkCallback func(ctx context.Context, content string)) (int, string) {
	if len(cmdArgs) == 0 {
		return 0, ""
	}

	var pidHook func(pid int)
	var cleanup func()
	if commandID != "" {
		pidHook = func(pid int) {
			cleanup = runner.RegisterCommandPID(pid, commandID, username)
		}
	}
	exitCode, output, _ := h.Executor.ExecWithStreamingHook(ctx, cmdArgs, username, groupname, env, timeout, commandID, pidHook, chunkCallback)
	if cleanup != nil {
		cleanup()
	}
	return exitCode, output
}
