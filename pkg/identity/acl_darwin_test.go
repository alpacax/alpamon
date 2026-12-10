package identity

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDarwinACLCheckUsesCallErrno(t *testing.T) {
	const acl = uintptr(1)
	for _, tc := range []struct {
		name        string
		getACL      uintptr
		getErrno    syscall.Errno
		entryErrno  syscall.Errno
		wantError   bool
		wantErrno   syscall.Errno
		wantMessage string
	}{
		{name: "no extended ACL", getErrno: syscall.ENOENT},
		{
			name: "ACL read failure", getErrno: syscall.ETIMEDOUT,
			wantError: true, wantErrno: syscall.ETIMEDOUT, wantMessage: "operation timed out (errno 60)",
		},
		{name: "ACL read failure without errno", wantError: true, wantMessage: "(errno 0)"},
		{name: "no entries", getACL: acl, entryErrno: syscall.EINVAL},
		{
			name: "entry read failure", getACL: acl, entryErrno: syscall.EIO,
			wantError: true, wantErrno: syscall.EIO, wantMessage: "input/output error (errno 5)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := os.CreateTemp(t.TempDir(), "acl-seam-")
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, file.Close()) })

			freed := false
			functions := darwinACLFunctions{
				get: func(int32, int32) (uintptr, syscall.Errno) { return tc.getACL, tc.getErrno },
				free: func(got uintptr) int32 {
					assert.Equal(t, acl, got)
					freed = true
					return 0
				},
				entry: func(got uintptr, index int32, _ *uintptr) (int32, syscall.Errno) {
					assert.Equal(t, acl, got)
					assert.Equal(t, int32(aclFirstEntry), index)
					return -1, tc.entryErrno
				},
			}
			err = checkDarwinACLWith(functions, file, ^uint64(0))
			if tc.wantError {
				require.Error(t, err)
				assert.ErrorIs(t, err, tc.wantErrno)
				assert.ErrorContains(t, err, file.Name())
				assert.ErrorContains(t, err, tc.wantMessage)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.getACL != 0, freed)
		})
	}
}

func TestDarwinCErrnoKeepsCInt(t *testing.T) {
	for _, tc := range []struct {
		raw  uintptr
		want syscall.Errno
	}{
		{raw: 0xdeadbeef_00000002, want: syscall.ENOENT},
		{raw: uintptr(syscall.EINVAL), want: syscall.EINVAL},
		{raw: 0, want: 0},
	} {
		assert.Equal(t, tc.want, cErrno(tc.raw), "raw %#x", tc.raw)
	}
}

func TestDarwinACLCheckUnderSchedulerChurn(t *testing.T) {
	dir := t.TempDir()
	file, err := os.CreateTemp(dir, "acl-check-")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, file.Close()) })

	ctx := t.Context()
	cmd := exec.CommandContext(ctx, "/bin/chmod", "-N", dir, file.Name())
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)

	procs := runtime.GOMAXPROCS(0)
	var churn sync.WaitGroup
	for worker := range 2 * procs {
		churn.Go(func() {
			for iteration := 1; ctx.Err() == nil; iteration++ {
				time.Sleep(time.Microsecond)
				runtime.Gosched()
				if worker == 0 && iteration%256 == 0 {
					runtime.GC()
				}
			}
		})
	}
	t.Cleanup(churn.Wait)

	for range min(4, max(2, procs)) {
		t.Run("check", func(t *testing.T) {
			t.Parallel()
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				require.NoError(t, checkUnixACL(file), "file %s", file.Name())
				require.NoError(t, checkAncestorACL(dir), "directory %s", dir)
			}
		})
	}
}

func TestDarwinInstallationAncestorACL(t *testing.T) {
	for _, tc := range []struct {
		permission string
		wantError  bool
	}{
		{permission: "read"},
		{permission: "write", wantError: true},
	} {
		t.Run(tc.permission, func(t *testing.T) {
			ancestor := t.TempDir()
			root := filepath.Join(ancestor, "data")
			require.NoError(t, os.Mkdir(root, 0o700))
			cmd := exec.CommandContext(t.Context(), "/bin/chmod", "+a", "everyone allow "+tc.permission, ancestor)
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, "%s", output)

			store, err := OpenAt(t.Context(), filepath.Join(root, "alpamon.db"))
			if store != nil {
				t.Cleanup(func() { assert.NoError(t, store.Close()) })
			}
			if tc.wantError {
				assert.ErrorContains(t, err, "unsafe extended ACL")
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestDarwinProtectedFileRejectsExtendedACL(t *testing.T) {
	files, err := openProtectedFiles(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, files.Close()) })
	const name = "protected.test"
	require.NoError(t, writeProtected(files, name, []byte("test")))

	cmd := exec.CommandContext(t.Context(), "/bin/chmod", "+a", "everyone allow read", filepath.Join(files.Name(), name))
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", output)
	_, err = readProtected(files, name, 8)
	assert.ErrorContains(t, err, "unsafe extended ACL")
}
