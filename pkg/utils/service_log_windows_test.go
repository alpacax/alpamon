package utils

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func serviceLogPath(t *testing.T) string {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs administrator access")
	}
	t.Setenv("ProgramData", t.TempDir())
	previous := ConfigDirSecured()
	t.Cleanup(func() { configDirSecured.Store(previous) })
	return filepath.Join(LogDir(), "alpamon.log")
}

func startLog(t *testing.T) *ServiceLog {
	t.Helper()
	w := NewServiceLog()
	t.Cleanup(func() { require.NoError(t, w.Close()) })
	waitForLogIdle(t, w)
	return w
}

// The caller can time out before the file operation finishes. Wait before
// inspecting the file or changing the next operation in a test.
func waitForLogIdle(t *testing.T, w *ServiceLog) {
	t.Helper()
	if w.until.Load() != nil {
		require.Eventually(t, func() bool { return w.until.Load() == nil }, 5*time.Second, time.Millisecond)
	}
}

func putLine(t *testing.T, w *ServiceLog, line string) {
	t.Helper()
	n, err := io.WriteString(w, line)
	require.NoError(t, err)
	require.Equal(t, len(line), n)
	waitForLogIdle(t, w)
}

func checkLogACL(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.LABEL_SECURITY_INFORMATION)
	require.NoError(t, err)
	assert.Contains(t, sd.String(), "O:BA")
	assert.Contains(t, sd.String(), "D:P")
	assert.Contains(t, sd.String(), ";;;SY)")
	assert.Contains(t, sd.String(), ";;;BA)")
	assert.Contains(t, sd.String(), "(ML;;NW;;;HI)")
	d, _, err := sd.DACL()
	require.NoError(t, err)
	assert.EqualValues(t, 2, d.AceCount)
}

func TestServiceLogExistingFiles(t *testing.T) {
	path := serviceLogPath(t)
	require.NoError(t, os.MkdirAll(LogDir(), 0700))
	for _, name := range []string{path, path + ".1"} {
		require.NoError(t, os.WriteFile(name, []byte("previous"), 0600))
	}
	p, err := windows.UTF16PtrFromString(path)
	require.NoError(t, err)
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	require.NoError(t, err)
	before := os.NewFile(uintptr(h), path)
	defer func() { assert.NoError(t, before.Close()) }()
	require.NoError(t, SecureConfigDir())
	w := startLog(t)
	putLine(t, w, "first\n")
	old, err := io.ReadAll(before)
	require.NoError(t, err)
	assert.Equal(t, "previous", string(old))
	_, err = before.WriteString("old")
	require.NoError(t, err)
	assert.FileExists(t, path)
	_, err = os.Lstat(path + ".1")
	assert.ErrorIs(t, err, os.ErrNotExist)
	checkLogACL(t, path)
	require.NoError(t, w.Close())
	require.NoError(t, SecureConfigDir())
	checkLogACL(t, path)
	putLine(t, startLog(t), "second\n")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "first\nsecond\n", string(data))
}

func TestServiceLogRotation(t *testing.T) {
	path := serviceLogPath(t)
	w := startLog(t)
	large := strings.Repeat("x", 20<<20)
	putLine(t, w, large+"tail\n")
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.EqualValues(t, 20<<20, info.Size())
	for _, line := range []string{"second\n", "third\n"} {
		putLine(t, w, line)
		archived, err := os.Stat(path + ".1")
		require.NoError(t, err)
		assert.EqualValues(t, 20<<20, archived.Size())
		checkLogACL(t, path+".1")
		checkLogACL(t, path)
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, line, string(data))
		require.NoError(t, os.Truncate(path, 20<<20))
	}
}

func TestServiceLogRecovery(t *testing.T) {
	path := serviceLogPath(t)
	w := startLog(t)
	putLine(t, w, "first\n")
	require.NoError(t, os.Truncate(path, 20<<20))
	rename := w.rename
	w.rename = func(string, string) error { return windows.ERROR_SHARING_VIOLATION }
	putLine(t, w, "second\n")
	stat, err := os.Stat(path)
	require.NoError(t, err)
	assert.EqualValues(t, (20<<20)+7, stat.Size())
	require.NoError(t, os.Truncate(path, 21<<20))
	putLine(t, w, "third\n")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "third\n", string(data))
	w.rename = rename
	w.write = func(*os.File, []byte) (int, error) { return 0, windows.ERROR_DISK_FULL }
	putLine(t, w, "lost\n")
	w.write = (*os.File).Write
	putLine(t, w, "backoff\n")
	w.retry = time.Time{}
	putLine(t, w, "fourth\n")
	data, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "third\nfourth\n", string(data))
}

func TestServiceLogDirectory(t *testing.T) {
	path := serviceLogPath(t)
	require.NoError(t, os.MkdirAll(filepath.Join(DataDir(), "identity"), 0700))
	require.NoError(t, os.MkdirAll(LogDir(), 0700))
	name, err := windows.UTF16PtrFromString(LogDir())
	require.NoError(t, err)
	// SetSecurityInfo propagates inheritable permissions to directory entries.
	const access = windows.GENERIC_READ | windows.WRITE_DAC | windows.FILE_WRITE_ATTRIBUTES
	h, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	require.NoError(t, err)
	defer func() { assert.NoError(t, windows.CloseHandle(h)) }()
	w := startLog(t)
	assert.False(t, ConfigDirSecured())
	putLine(t, w, "first\n")
	checkLogACL(t, path)
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)")
	require.NoError(t, err)
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
	current, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	require.Contains(t, current.String(), ";;;WD)")
	checkLogACL(t, path)
	require.NoError(t, os.Truncate(path, 20<<20))
	putLine(t, w, "second\n")
	checkLogACL(t, path)
	checkLogACL(t, path+".1")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "second\n", string(data))
}

func TestServiceLogLinks(t *testing.T) {
	path := serviceLogPath(t)
	target := filepath.Join(t.TempDir(), "other")
	require.NoError(t, os.WriteFile(target, []byte("original"), 0600))
	require.NoError(t, os.MkdirAll(LogDir(), 0700))
	require.NoError(t, os.Symlink(target, path))
	require.NoError(t, os.Link(target, path+".1"))
	putLine(t, startLog(t), "start\n")
	data, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "original", string(data))
	data, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "start\n", string(data))
}

func TestServiceLogConcurrentProcesses(t *testing.T) {
	if id := os.Getenv("ALPAMON_LOG_WRITER"); id != "" {
		w := startLog(t)
		for i := 0; i < 500; i++ {
			putLine(t, w, fmt.Sprintf("%s-%d\n", id, i))
		}
		return
	}
	path := serviceLogPath(t)
	putLine(t, startLog(t), "begin\n")
	var cmds []*exec.Cmd
	var want []string
	for _, id := range []string{"a", "b"} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestServiceLogConcurrentProcesses$")
		cmd.Env = append(os.Environ(), "ALPAMON_LOG_WRITER="+id)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		require.NoError(t, cmd.Start())
		cmds = append(cmds, cmd)
		for i := 0; i < 500; i++ {
			want = append(want, fmt.Sprintf("%s-%d", id, i))
		}
	}
	for _, cmd := range cmds {
		require.NoError(t, cmd.Wait())
	}
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.ElementsMatch(t, append(want, "begin"), strings.Fields(string(bytes.TrimSpace(data))))
}

func TestServiceLogLockedFile(t *testing.T) {
	path := serviceLogPath(t)
	w := startLog(t)
	putLine(t, w, "first\n")
	require.NoError(t, w.Close())
	name, err := windows.UTF16PtrFromString(path)
	require.NoError(t, err)
	h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	require.NoError(t, err)
	w = startLog(t)
	putLine(t, w, "unavailable\n")
	require.NoError(t, windows.CloseHandle(h))
	w.retry = time.Time{}
	putLine(t, w, "resumed\n")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "first\nresumed\n", string(data))
}

func TestServiceLogDirectoryLink(t *testing.T) {
	path := serviceLogPath(t)
	target := t.TempDir()
	require.NoError(t, os.MkdirAll(ConfigDir(), 0700))
	require.NoError(t, os.Symlink(target, LogDir()))
	w := startLog(t)
	putLine(t, w, "unavailable\n")
	entries, err := os.ReadDir(target)
	require.NoError(t, err)
	assert.Empty(t, entries)
	require.NoError(t, os.Remove(LogDir()))
	w.retry = time.Time{}
	putLine(t, w, "resumed\n")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "resumed\n", string(data))
}

func TestServiceLogReopens(t *testing.T) {
	for _, operation := range []string{"delete", "move", "full replacement", "remove directory", "recreate directory"} {
		t.Run(operation, func(t *testing.T) {
			path := serviceLogPath(t)
			w := startLog(t)
			putLine(t, w, "first\n")
			switch operation {
			case "move", "full replacement":
				require.NoError(t, os.Rename(path, path+".saved"))
				if operation == "full replacement" {
					putLine(t, startLog(t), "other\n")
					require.NoError(t, os.Truncate(path, 20<<20))
				}
			case "delete":
				require.NoError(t, os.Remove(path))
			default:
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.Remove(LogDir()))
				if operation == "recreate directory" {
					require.NoError(t, os.Mkdir(LogDir(), 0700))
				}
			}
			putLine(t, w, "second\n")
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "second\n", string(data))
			checkLogACL(t, path)
			if operation == "move" {
				saved, err := os.ReadFile(path + ".saved")
				require.NoError(t, err)
				assert.Equal(t, "first\n", string(saved))
			}
		})
	}
}

func TestServiceLogOtherProcessRotates(t *testing.T) {
	if os.Getenv("ALPAMON_TEST_ROTATE") == "1" {
		putLine(t, startLog(t), "child\n")
		return
	}
	path := serviceLogPath(t)
	w := startLog(t)
	putLine(t, w, "first\n")
	require.NoError(t, os.Truncate(path, 20<<20))
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestServiceLogOtherProcessRotates$")
	cmd.Env = append(os.Environ(), "ALPAMON_TEST_ROTATE=1")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", out)
	before, err := w.root.Lstat(logBackup)
	require.NoError(t, err)
	require.EqualValues(t, 20<<20, before.Size())
	putLine(t, w, "parent\n")
	after, err := w.root.Lstat(logBackup)
	require.NoError(t, err)
	assert.True(t, os.SameFile(before, after))
	assert.Equal(t, before.Size(), after.Size())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "child\nparent\n", string(data))
}

func TestServiceLogSimultaneousRotation(t *testing.T) {
	testContendedRotation(t, 20<<20, false)
}

func TestServiceLogBusyTruncation(t *testing.T) {
	testContendedRotation(t, 21<<20, true)
}

func testContendedRotation(t *testing.T, size int64, blocked bool) {
	path := serviceLogPath(t)
	owner, other := startLog(t), startLog(t)
	putLine(t, owner, "first\n")
	require.NoError(t, os.Truncate(path, size))
	var accepted atomic.Int32
	other.write = func(f *os.File, p []byte) (int, error) {
		accepted.Add(1)
		return f.Write(p)
	}
	entered, release, written := make(chan struct{}), make(chan struct{}), make(chan struct{})
	rename := owner.rename
	owner.rename = func(from, to string) error {
		close(entered)
		<-release
		if blocked {
			return windows.ERROR_SHARING_VIOLATION
		}
		return rename(from, to)
	}
	owner.write = func(f *os.File, p []byte) (int, error) {
		defer close(written)
		return f.Write(p)
	}
	go func() { _, _ = owner.Write([]byte("owner\n")) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("rotation did not start")
	}
	putLine(t, other, "competing\n")
	close(release)
	select {
	case <-written:
	case <-time.After(time.Second):
		t.Fatal("rotation did not finish")
	}
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, int(accepted.Load()), strings.Count(string(data), "competing\n"), "an accepted line disappeared")
	assert.Zero(t, accepted.Load(), "a busy lock must drop the line")
	assert.Equal(t, "owner\n", string(data))
	putLine(t, other, "after\n")
	data, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "owner\nafter\n", string(data))
	if !blocked {
		archive, err := os.Open(path + ".1")
		require.NoError(t, err)
		defer func() { assert.NoError(t, archive.Close()) }()
		line := make([]byte, 6)
		_, err = archive.ReadAt(line, 0)
		require.NoError(t, err)
		assert.Equal(t, "first\n", string(line))
	}
}

func TestServiceLogSmallWritesDuringTruncation(t *testing.T) {
	const largeSize = 2 << 20
	if os.Getenv("ALPAMON_TEST_TRUNCATE") == "1" {
		w := startLog(t)
		w.rename = func(string, string) error {
			// Pause after the size check until the other process has tried a short write.
			_, _ = os.Stdout.WriteString("!")
			_, _ = io.ReadFull(os.Stdin, make([]byte, 1))
			return windows.ERROR_SHARING_VIOLATION
		}
		putLine(t, w, strings.Repeat("L", largeSize-1)+"\n")
		return
	}

	path := serviceLogPath(t)
	w := startLog(t)
	require.NoError(t, os.Truncate(path, (20<<20)-128))
	var accepted bytes.Buffer
	w.write = func(f *os.File, p []byte) (int, error) {
		n, err := f.Write(p)
		accepted.Write(p[:n])
		return n, err
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServiceLogSmallWritesDuringTruncation$")
	cmd.Env = append(os.Environ(), "ALPAMON_TEST_TRUNCATE=1")
	cmd.Stderr = os.Stderr
	ready, err := cmd.StdoutPipe()
	require.NoError(t, err)
	resume, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	signal := make([]byte, 1)
	_, err = io.ReadFull(ready, signal)
	require.NoError(t, err)
	require.Equal(t, "!", string(signal))
	for i := range 5 {
		putLine(t, w, fmt.Sprintf("before-%d\n", i))
	}
	_, err = resume.Write(signal)
	require.NoError(t, err)
	require.NoError(t, resume.Close())
	for i := range 100 {
		putLine(t, w, fmt.Sprintf("during-%d\n", i))
	}
	require.NoError(t, cmd.Wait())
	var after strings.Builder
	for i := range 100 {
		line := fmt.Sprintf("after-%d\n", i)
		putLine(t, w, line)
		after.WriteString(line)
	}
	require.NoError(t, w.Close())
	select {
	case <-w.done:
	case <-time.After(time.Second):
		t.Fatal("file writer did not finish")
	}
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(data), largeSize)
	assert.Equal(t, accepted.String(), string(data[largeSize:]), "truncation erased an accepted short write")
	require.GreaterOrEqual(t, len(data), largeSize+after.Len())
	assert.Equal(t, after.String(), string(data[len(data)-after.Len():]))
}

func TestServiceLogWriteCost(t *testing.T) {
	path := serviceLogPath(t)
	w := startLog(t)
	line := bytes.Repeat([]byte("x"), 127)
	line = append(line, '\n')
	const count = 2000
	start := time.Now()
	for range count {
		_, _ = w.Write(line)
	}
	elapsed := time.Since(start)
	waitForLogIdle(t, w)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.EqualValues(t, count*len(line), info.Size())
	t.Logf("%d sequential 128-byte writes, mean %s per write", count, elapsed/count)
}
