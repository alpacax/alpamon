//go:build !windows

package file

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type cleanupErrorReader struct {
	swap func() error
	err  error
}

type transferReaderFunc func([]byte) (int, error)

func (f transferReaderFunc) Read(p []byte) (int, error) {
	return f(p)
}

func TestCanceledTeeDownloadRemovesItsPartialFile(t *testing.T) {
	for _, tc := range []struct {
		name         string
		blockedWrite bool
		replace      bool
	}{
		{name: "blocked stdin write", blockedWrite: true},
		{name: "between source reads"},
		{name: "replacement destination", replace: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "output")
			pipeReader, pipeWriter, err := os.Pipe()
			require.NoError(t, err)
			defer func() { _ = pipeReader.Close() }()
			defer func() { _ = pipeWriter.Close() }()
			deadline, stop := context.WithTimeout(t.Context(), 10*time.Second)
			defer stop()
			ctx, cancel := context.WithCancelCause(deadline)
			defer cancel(nil)

			original := fileHelperCommand
			t.Cleanup(func() { fileHelperCommand = original })
			fileHelperCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
				if name != "/bin/sh" || len(args) != 2 {
					return original(ctx, name, args...)
				}
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTeeStallHelper$", "--", path)
				cmd.ExtraFiles = []*os.File{pipeWriter}
				return cmd
			}

			ready := make(chan struct{})
			go func() {
				var signal [1]byte
				if _, err := io.ReadFull(pipeReader, signal[:]); err != nil {
					return
				}
				close(ready)
				if tc.blockedWrite {
					// The helper holds stdin open without draining it after the first byte.
					timer := time.NewTimer(100 * time.Millisecond)
					defer timer.Stop()
					select {
					case <-timer.C:
						cancel(errFileIdle)
					case <-ctx.Done():
					}
				}
			}()

			first := true
			body := transferReaderFunc(func(p []byte) (int, error) {
				if tc.blockedWrite {
					return len(p), nil
				}
				if first {
					first = false
					p[0] = 'x'
					return 1, nil
				}
				select {
				case <-ready:
					if tc.replace {
						require.NoError(t, os.Rename(path, path+".original"))
						require.NoError(t, os.WriteFile(path, []byte("replacement"), 0600))
					}
					cancel(errFileIdle)
					return 0, nil
				case <-ctx.Done():
					return 0, ctx.Err()
				}
			})
			h := NewFileHandler(nil, nil)
			h.demote = func(string, string, utils.DemoteOptions) (*utils.DemoteResult, error) {
				return &utils.DemoteResult{SysProcAttr: &syscall.SysProcAttr{}, User: &user.User{}}, nil
			}
			stubFileHTTPTransport(t, transferRoundTripper(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body), ContentLength: -1}, nil
			}))

			code, message, err := h.Execute(ctx, common.Download.String(), &common.CommandArgs{
				Type: "url", Content: "https://example.test/file", Path: utils.ToWirePath(path), AllowOverwrite: true,
			})

			require.ErrorIs(t, context.Cause(ctx), errFileIdle, "the helper must have written the first byte")
			assert.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, common.TimeoutExitCode, code)
			assert.Equal(t, "Command timed out after 1m0s", message)
			if tc.replace {
				got, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, "replacement", string(got))
				return
			}
			_, err = os.Stat(path)
			assert.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestTeeStallHelper(t *testing.T) {
	if len(os.Args) != 4 || os.Args[1] != "-test.run=^TestTeeStallHelper$" || os.Args[2] != "--" {
		return
	}
	dst, err := os.Create(os.Args[3])
	require.NoError(t, err)
	info, err := dst.Stat()
	require.NoError(t, err)
	_, err = fmt.Fprintln(os.Stdout, testFileIdentity(info))
	require.NoError(t, err)
	_, err = io.CopyN(dst, os.Stdin, 1)
	require.NoError(t, err)
	require.NoError(t, dst.Close())
	ready := os.NewFile(3, "ready")
	_, err = ready.Write([]byte{1})
	require.NoError(t, err)
	require.NoError(t, ready.Close())
	// Keep the input pipe open until CommandContext kills the helper.
	time.Sleep(30 * time.Second)
}

func testFileIdentity(info os.FileInfo) string {
	stat := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", stat.Dev, stat.Ino)
}

func (r *cleanupErrorReader) Read([]byte) (int, error) {
	if r.swap != nil {
		r.err = r.swap()
		r.swap = nil
	}
	return 0, io.ErrUnexpectedEOF
}

func TestWriteFileAs_CleanupLeavesNonEmptyUnrelatedDirectory(t *testing.T) {
	dir := t.TempDir()
	userParent := filepath.Join(dir, "requester")
	otherParent := filepath.Join(dir, "unrelated")
	require.NoError(t, os.Mkdir(userParent, 0700))
	require.NoError(t, os.Mkdir(otherParent, 0700))
	unrelated := filepath.Join(otherParent, "new")
	require.NoError(t, os.MkdirAll(filepath.Join(unrelated, "output"), 0700))
	source := &cleanupErrorReader{swap: func() error {
		if err := os.Rename(userParent, userParent+"-old"); err != nil {
			return err
		}
		return os.Symlink(otherParent, userParent)
	}}
	err := writeFileAs(t.Context(), filepath.Join(userParent, "new", "output"), source, &syscall.SysProcAttr{}, true)
	require.Error(t, err)
	require.NoError(t, source.err)
	assert.DirExists(t, unrelated, "cleanup removes only empty directories, one rmdir at a time")
}

func TestWriteFileAs_CleanupKeepsNonEmptyCreatedDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "nested", "output")
	kept := filepath.Join(filepath.Dir(path), "keep")
	source := &cleanupErrorReader{swap: func() error {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		return os.WriteFile(kept, []byte("keep"), 0644)
	}}
	err := writeFileAs(t.Context(), path, source, &syscall.SysProcAttr{}, true)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.NoError(t, source.err)
	got, err := os.ReadFile(kept)
	require.NoError(t, err)
	assert.Equal(t, "keep", string(got))
	assert.DirExists(t, filepath.Dir(path))
}

func TestRemoveCreatedDirsAsRequester_ContinuesPastMissingDirectory(t *testing.T) {
	root := t.TempDir()
	removeCreatedDirsAsRequester(t.Context(), filepath.Join(root, "gone"), root, &syscall.SysProcAttr{})
	_, err := os.Stat(root)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestRemoveCreatedDirsAsRequester_StopsAtUnsearchableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory search permission")
	}
	base := t.TempDir()
	createdRoot := filepath.Join(base, "created")
	locked := filepath.Join(createdRoot, "locked")
	require.NoError(t, os.MkdirAll(locked, 0755))
	require.NoError(t, os.Chmod(locked, 0))
	t.Cleanup(func() { _ = os.Chmod(locked, 0755) })
	removeCreatedDirsAsRequester(t.Context(), filepath.Join(locked, "missing"), createdRoot, &syscall.SysProcAttr{})
	assert.DirExists(t, locked)
	assert.DirExists(t, createdRoot)
}

func TestRemoveCreatedDirsAsRequester_IgnoresRelativePath(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)
	require.NoError(t, os.MkdirAll(filepath.Join("relative", "dir"), 0755))
	original := fileHelperCommand
	t.Cleanup(func() { fileHelperCommand = original })
	ran := false
	fileHelperCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		ran = true
		return original(ctx, name, args...)
	}
	removeCreatedDirsAsRequester(t.Context(), filepath.Join("relative", "dir"), "relative", &syscall.SysProcAttr{})
	assert.False(t, ran)
	assert.DirExists(t, filepath.Join("relative", "dir"))
}

func TestRemoveCreatedDirsAsRequester_RunsAfterCancellation(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "new")
	leaf := filepath.Join(root, "nested")
	require.NoError(t, os.MkdirAll(leaf, 0755))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	removeCreatedDirsAsRequester(ctx, leaf, root, &syscall.SysProcAttr{})
	_, err := os.Stat(root)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.DirExists(t, base)
}

func TestRemoveCreatedDirsAsRequester_RemovesPartiallyCreatedParents(t *testing.T) {
	base := t.TempDir()
	createdRoot := filepath.Join(base, "created")
	require.NoError(t, os.Mkdir(createdRoot, 0755))
	removeCreatedDirsAsRequester(t.Context(), filepath.Join(createdRoot, "missing", "deeper"), createdRoot, &syscall.SysProcAttr{})
	_, err := os.Stat(createdRoot)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.DirExists(t, base)
}

func TestRequesterCleanupCommandsHaveDetachedDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	original := fileHelperCommand
	t.Cleanup(func() { fileHelperCommand = original })
	var commands []string
	fileHelperCommand = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		commands = append(commands, name)
		assert.NoError(t, ctx.Err())
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		assert.InDelta(t, 30, time.Until(deadline).Seconds(), 1)
		return exec.CommandContext(ctx, "/bin/sh", "-c", "exit 1")
	}
	attr := &syscall.SysProcAttr{}
	removeAsRequester(ctx, filepath.Join(t.TempDir(), "output"), "1:2", attr)
	root := filepath.Join(t.TempDir(), "new")
	removeCreatedDirsAsRequester(ctx, root, root, attr)
	assert.Equal(t, []string{"/bin/sh", "/bin/rmdir", "/bin/sh"}, commands)
}
