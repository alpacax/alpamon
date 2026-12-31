// Package leasetest runs every command of a handler on a protected installation and
// ends its connection after each process it launches and each change of its own.
package leasetest

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// reads are the programs that only read. Everything else counts as a change.
var reads = []string{
	"apt-cache madison ",
	"apt-mark showhold",
	"brew list ",
	"dpkg-query -W ",
	"firewall-cmd --state",
	"getent passwd ",
	"iptables -L ",
	"iptables -S",
	"iptables-save",
	"loginctl list-users ",
	"nft -a list ",
	"nft -j list ",
	"nft list ",
	"rpm -q ",
	"sh -c brew outdated ",
	"systemctl cat ",
	"systemctl is-active ",
	"systemctl list-unit-files ",
	"systemctl list-units ",
	"systemctl show ",
	"ufw status",
	"which ",
	"zypper --non-interactive locks",
	"zypper --non-interactive lr ",
}

// tempDir is the part of a t.TempDir path that differs between two runs.
var tempDir = regexp.MustCompile(`/Test[^/]*/`)

func onlyReads(line string) bool {
	name, args, _ := strings.Cut(line, " ")
	line = filepath.Base(name) + " " + args
	return slices.ContainsFunc(reads, func(read string) bool { return strings.HasPrefix(line, read) })
}

// Run is one execution of a command.
type Run struct {
	Handler common.Handler
	Args    *common.CommandArgs
	// State lists what the agent itself changed or could have changed. It must not take
	// a lock that the handler holds during a launch. Optional.
	State func() []string
	// Settle waits for work that goes on after the answer. Optional.
	Settle func()
}

// Case is a command in one situation. Setup prepares it from scratch: the handler gets
// executor, which passes the processes it starts on to Next.
type Case struct {
	Name    string
	Command common.CommandType
	Setup   func(t *testing.T, executor *Executor) Run
}

// Check requires that every command of handler is in cases, or in elsewhere with the
// reason why it is not. While only reads ran, the end of the connection must keep the
// command from any change, and its answer must be a failure. After a change, the agent's own ones included, the command
// must go on to its end.
func Check(t *testing.T, handler common.Handler, elsewhere map[common.CommandType]string, cases []Case) {
	t.Helper()
	covered := maps.Clone(elsewhere)
	if covered == nil {
		covered = map[common.CommandType]string{}
	}
	for _, c := range cases {
		covered[c.Command] = c.Name
	}
	for _, command := range handler.Commands() {
		assert.NotEmpty(t, covered[common.CommandType(command)], "%s: no case ends its connection", command)
	}
	for _, c := range cases {
		t.Run(string(c.Command)+" "+c.Name, func(t *testing.T) {
			whole := c.run(t, "whole", never, never)
			require.Zero(t, whole.code, whole.answer)
			require.True(t, !slices.Equal(whole.before, whole.after) ||
				slices.ContainsFunc(whole.launches, func(l launch) bool { return !onlyReads(l.line) }), "the case changes nothing")
			for _, l := range whole.launches {
				assert.Equal(t, onlyReads(l.line), l.probe, "launched as a probe: %s", l.line)
			}
			for k := range len(whole.launches) + 1 {
				got := c.run(t, fmt.Sprintf("connection ends after launch %d", k), k, never)
				begun := !slices.Equal(got.before, got.atEnd) ||
					slices.ContainsFunc(whole.launches[:k], func(l launch) bool { return !onlyReads(l.line) })
				if begun {
					assert.Equal(t, whole.lines(), got.lines(), "after launch %d a started command goes on", k)
					assert.Equal(t, whole.after, got.after, "after launch %d a started command goes on", k)
					continue
				}
				assert.Equal(t, whole.lines()[:k], got.lines(), "after launch %d nothing had changed", k)
				assert.Equal(t, got.before, got.after, "after launch %d nothing had changed", k)
				if !slices.Equal(whole.lines(), got.lines()) || !slices.Equal(whole.after, got.after) {
					assert.NotZero(t, got.code, "after launch %d the command left something undone: %s", k, got.answer)
					assert.Contains(t, got.answer, agentlease.ErrEnded.Error(), "after launch %d", k)
				}
			}
			for n := 1; n <= whole.changes; n++ {
				got := c.run(t, fmt.Sprintf("connection ends after own change %d", n), never, n)
				assert.Zero(t, got.code, "after own change %d: %s", n, got.answer)
				assert.Equal(t, whole.lines(), got.lines(), "after own change %d the command goes on", n)
				assert.Equal(t, whole.after, got.after, "after own change %d the command goes on", n)
			}
		})
	}
}

const never = -1

type result struct {
	launches             []launch
	changes              int // of the agent itself, before its last launch
	before, atEnd, after []string
	code                 int
	answer               string
}

func (r result) lines() []string {
	lines := []string{}
	for _, l := range r.launches {
		lines = append(lines, l.line)
	}
	return lines
}

// run executes the command once. Its connection ends after that many launches or that
// many changes of the agent itself.
func (c Case) run(t *testing.T, name string, launches, changes int) (r result) {
	t.Run(name, func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			lease := &agentlease.Lease{}
			lease.Protect()
			grant := lease.Install("", "", "1", agentlease.Now().Add(24*time.Hour))
			executor := &Executor{Next: common.NewMockCommandExecutor(t)}
			run := c.Setup(t, executor)
			state := func() []string {
				if run.State == nil {
					return nil
				}
				return run.State()
			}
			r.before, r.atEnd = state(), state()
			var last []string
			executor.launched = func(count int) {
				last = state()
				if count == launches {
					r.atEnd = last
					grant.End()
				}
			}
			executor.changed = func(sure bool) {
				now := state()
				if !sure && slices.Equal(last, now) {
					return
				}
				last = now
				if r.changes++; r.changes == changes {
					grant.End()
				}
			}
			executor.launched(0)
			code, output, err := run.Handler.Execute(agentlease.WithGrant(t.Context(), grant), string(c.Command), run.Args)
			if run.Settle != nil {
				run.Settle()
			}
			synctest.Wait() // orders what other goroutines wrote before the reads below
			r.code, r.answer = code, fmt.Sprintf("%s %v", output, err)
			r.after, r.launches = state(), executor.launches
		})
	})
	return r
}

type launch struct {
	line  string
	probe bool
}

// Executor checks the connection as it launches a process, like the real one.
type Executor struct {
	Next common.CommandExecutor

	mu       sync.Mutex
	launches []launch
	launched func(count int) // nil during Setup, whose processes do not count
	changed  func(sure bool)
}

// Changed tells that the agent just made a change of its own. Without it, one that
// State shows is found at the next launch.
func (e *Executor) Changed() {
	if e.changed != nil {
		e.changed(true)
	}
}

func (e *Executor) launch(ctx context.Context, start func() (int, string, error), name string, args ...string) (int, string, error) {
	if e.launched == nil {
		return start()
	}
	e.changed(false)
	if err := agentlease.CheckStart(ctx); err != nil {
		return 1, err.Error(), err
	}
	agentlease.Started(ctx)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.launches = append(e.launches, launch{tempDir.ReplaceAllString(strings.Join(append([]string{name}, args...), " "), "/"), agentlease.IsProbe(ctx)})
	code, output, err := start()
	e.launched(len(e.launches))
	return code, output, err
}

func (e *Executor) Run(ctx context.Context, name string, args ...string) (int, string, error) {
	return e.launch(ctx, func() (int, string, error) { return e.Next.Run(ctx, name, args...) }, name, args...)
}

func (e *Executor) RunAsUser(ctx context.Context, username, name string, args ...string) (int, string, error) {
	return e.launch(ctx, func() (int, string, error) { return e.Next.RunAsUser(ctx, username, name, args...) }, name, args...)
}

func (e *Executor) RunWithInput(ctx context.Context, input, name string, args ...string) (int, string, error) {
	return e.launch(ctx, func() (int, string, error) { return e.Next.RunWithInput(ctx, input, name, args...) }, name, args...)
}

func (e *Executor) RunWithTimeout(ctx context.Context, timeout time.Duration, name string, args ...string) (int, string, error) {
	return e.launch(ctx, func() (int, string, error) { return e.Next.RunWithTimeout(ctx, timeout, name, args...) }, name, args...)
}

func (e *Executor) Exec(ctx context.Context, args []string, username, groupname string, env map[string]string, timeout time.Duration) (int, string, error) {
	return e.launch(ctx, func() (int, string, error) { return e.Next.Exec(ctx, args, username, groupname, env, timeout) }, args[0], args[1:]...)
}

func (e *Executor) ExecWithHook(ctx context.Context, args []string, username, groupname string, env map[string]string, timeout time.Duration, pidHook func(pid int)) (int, string, error) {
	return e.launch(ctx, func() (int, string, error) {
		return e.Next.ExecWithHook(ctx, args, username, groupname, env, timeout, pidHook)
	}, args[0], args[1:]...)
}

func (e *Executor) ExecWithStreamingHook(ctx context.Context, args []string, username, groupname string, env map[string]string, timeout time.Duration, commandID string, pidHook func(pid int), chunkCallback func(ctx context.Context, content string)) (int, string, error) {
	return e.launch(ctx, func() (int, string, error) {
		return e.Next.ExecWithStreamingHook(ctx, args, username, groupname, env, timeout, commandID, pidHook, chunkCallback)
	}, args[0], args[1:]...)
}

func (e *Executor) ExecFileWithStreamingHook(ctx context.Context, file *os.File, args []string, username, groupname string, env map[string]string, timeout time.Duration, commandID string, pidHook func(pid int), chunkCallback func(ctx context.Context, content string)) (int, string, error) {
	return e.launch(ctx, func() (int, string, error) {
		return e.Next.ExecFileWithStreamingHook(ctx, file, args, username, groupname, env, timeout, commandID, pidHook, chunkCallback)
	}, args[0], args[1:]...)
}

// StartDetached belongs to no command.
func (e *Executor) StartDetached(name string, args ...string) error {
	_, _, err := e.launch(context.Background(), func() (int, string, error) { return 0, "", e.Next.StartDetached(name, args...) }, name, args...)
	return err
}

// Files lists the files below dirs with their mode and content. It leaves out lock files
// and an empty archive folder, which a command that does not start may leave behind.
func Files(t *testing.T, dirs ...string) []string {
	files := []string{}
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name, _ := filepath.Rel(dir, path)
			if strings.HasSuffix(name, ".lock") {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			content := ""
			if entry.IsDir() {
				if inside, _ := os.ReadDir(path); entry.Name() == "deleted_users" && len(inside) == 0 {
					return nil
				}
			} else if data, err := os.ReadFile(path); err == nil {
				content = string(data)
			}
			files = append(files, fmt.Sprintf("%s %s %s", name, info.Mode(), tempDir.ReplaceAllString(content, "/")))
			return nil
		})
		if !os.IsNotExist(err) {
			require.NoError(t, err)
		}
	}
	return files
}
