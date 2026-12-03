package planstep

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStoreContentionBetweenProcesses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "nonces.sqlite3")
	store, err := Open(ctx, path, "s1", "prod")
	require.NoError(t, err)
	_, err = store.db.ExecContext(ctx, "UPDATE state SET anchor_boot = 0, anchor_wall = 0, floor = 0, admit_after = ?", int64(quarantine))
	require.NoError(t, err)
	require.NoError(t, store.Close())

	exe, err := os.Executable()
	require.NoError(t, err)
	first := exec.CommandContext(ctx, exe, "-test.run=^TestStoreContendingProcess$")
	second := exec.CommandContext(ctx, exe, "-test.run=^TestStoreContendingProcess$")
	first.Env = []string{"PLAN_STEP_TEST_STORE=" + path}
	second.Env = first.Env
	require.NoError(t, first.Start())
	defer func() { _ = first.Process.Kill() }()
	require.NoError(t, second.Start())
	defer func() { _ = second.Process.Kill() }()
	results := []int{processResult(t, first), processResult(t, second)}
	assert.ElementsMatch(t, []int{0, 2}, results)
}

func TestStoreReplayAfterProcessDies(t *testing.T) {
	for _, stage := range []string{"before acknowledgement", "after start"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			path := filepath.Join(t.TempDir(), "nonces.sqlite3")
			store, err := Open(ctx, path, "s1", "prod")
			require.NoError(t, err)
			_, err = store.db.ExecContext(ctx, "UPDATE state SET anchor_boot = 0, anchor_wall = 0, floor = 0, admit_after = ?", int64(quarantine))
			require.NoError(t, err)
			require.NoError(t, store.Close())

			exe, err := os.Executable()
			require.NoError(t, err)
			worker := exec.CommandContext(ctx, exe, "-test.run=^TestStoreContendingProcess$")
			worker.Env = []string{"PLAN_STEP_TEST_STORE=" + path, "PLAN_STEP_TEST_STAGE=" + stage}
			output, err := worker.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, worker.Start())
			defer func() { _ = worker.Process.Kill() }()
			line, err := bufio.NewReader(output).ReadString('\n')
			require.NoError(t, err)
			require.Equal(t, stage+"\n", line)
			require.NoError(t, worker.Process.Kill())
			require.Error(t, worker.Wait())

			retry := exec.CommandContext(ctx, exe, "-test.run=^TestStoreContendingProcess$")
			retry.Env = []string{"PLAN_STEP_TEST_STORE=" + path}
			require.NoError(t, retry.Start())
			assert.Equal(t, 2, processResult(t, retry))
		})
	}
}

func TestStoreHarmlessChild(t *testing.T) {
	if os.Getenv("PLAN_STEP_TEST_CHILD") == "1" {
		_, _ = fmt.Println("started")
	}
}

func TestStoreRejectsJournalFaults(t *testing.T) {
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("strace fault injection is unavailable")
	}
	for _, tc := range []struct{ name, syscalls, errno, trace string }{
		{"ENOSPC on creation", "open,openat,openat2", "ENOSPC", `open(at|at2)?\(.*-journal".*O_CREAT.*ENOSPC.*INJECTED`},
		{"permission denied on creation", "open,openat,openat2", "EACCES", `open(at|at2)?\(.*-journal".*O_CREAT.*EACCES.*INJECTED`},
		{"sync failure", "fdatasync,fsync", "EIO", `(fdatasync|fsync)\(.*-journal.*EIO.*INJECTED`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			path := filepath.Join(t.TempDir(), "nonces.sqlite3")
			store, err := Open(ctx, path, "s1", "prod")
			require.NoError(t, err)
			_, err = store.db.ExecContext(ctx, "UPDATE state SET anchor_boot = 0, anchor_wall = 0, floor = 0, admit_after = ?", int64(quarantine))
			require.NoError(t, err)
			require.NoError(t, store.Close())

			exe, err := os.Executable()
			require.NoError(t, err)
			cmd := exec.CommandContext(ctx, strace, "-f", "-y", "-P", path+"-journal",
				"-e", "trace="+tc.syscalls, "-e", "inject="+tc.syscalls+":error="+tc.errno,
				exe, "-test.run=^TestStoreContendingProcess$")
			cmd.Env = []string{"PLAN_STEP_TEST_STORE=" + path, "PLAN_STEP_TEST_STAGE=expect storage failure"}
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", output)
			assert.Regexp(t, "(?m)"+tc.trace, string(output))

			retry := exec.CommandContext(ctx, exe, "-test.run=^TestStoreContendingProcess$")
			retry.Env = []string{"PLAN_STEP_TEST_STORE=" + path}
			require.NoError(t, retry.Run())
		})
	}
}

func processResult(t *testing.T, cmd *exec.Cmd) int {
	t.Helper()
	err := cmd.Wait()
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	return exit.ExitCode()
}

func TestStoreContendingProcess(t *testing.T) {
	path := os.Getenv("PLAN_STEP_TEST_STORE")
	if path == "" {
		return
	}
	ctx := context.Background()
	store, err := Open(ctx, path, "s1", "prod")
	require.NoError(t, err)
	epoch, _, err := bootClock()
	require.NoError(t, err)
	store.clock = func() (string, time.Duration, error) { return epoch, quarantine, nil }
	store.wall = func() time.Time { return time.Unix(1000, 0) }
	_, err = store.Consume(ctx, Claim{Enrollment: "e1", Nonce: make([]byte, 16), CommandID: "c1", IssuedAt: 1000, ExpiresAt: 1300, SessionExpiresAt: 1600})
	require.NoError(t, store.Close())
	stage := os.Getenv("PLAN_STEP_TEST_STAGE")
	if stage == "expect storage failure" {
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrConsumed)
		assert.NotErrorIs(t, err, ErrQuarantine)
		return
	}
	if err == ErrConsumed {
		os.Exit(2)
	}
	require.NoError(t, err)
	if stage == "" {
		return
	}
	if stage == "after start" {
		exe, err := os.Executable()
		require.NoError(t, err)
		child := exec.Command(exe, "-test.run=^TestStoreHarmlessChild$")
		child.Env = []string{"PLAN_STEP_TEST_CHILD=1"}
		output, err := child.Output()
		require.NoError(t, err)
		require.Contains(t, string(output), "started")
	}
	_, _ = fmt.Println(stage)
	time.Sleep(time.Minute)
}
