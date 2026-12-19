package file

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRootOnly_OverwriteHonorsProtectedRegular(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("credential demotion requires root")
	}
	const setting = "/proc/sys/fs/protected_regular"
	protection, err := os.ReadFile(setting)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("the kernel does not expose fs.protected_regular")
	}
	require.NoError(t, err)
	if strings.TrimSpace(string(protection)) == "0" {
		t.Skip("fs.protected_regular is disabled, so the kernel permits the overwrite")
	}

	uid, gid := nobodyIDs(t)
	// The account fixtures also use UID 2 for bin. Use it only if it exists.
	other, err := user.LookupId("2")
	if err != nil || uid == 0 || uid == 2 {
		t.Skip("requires the distinct non-root fixture accounts nobody and UID 2")
	}
	otherGID, err := strconv.ParseUint(other.Gid, 10, 32)
	require.NoError(t, err)
	owner := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	requester := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 2, Gid: uint32(otherGID)}}
	useAccessibleFileWorker(t)
	dir, err := os.MkdirTemp("/tmp", "alpamon-protected-regular-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	require.NoError(t, os.Chmod(dir, os.ModeSticky|0777))

	path := filepath.Join(dir, "owned-file")
	require.NoError(t, writeFileAs(t.Context(), path, strings.NewReader("original"), owner, false))
	require.NoError(t, os.Chmod(path, 0666))
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.EqualValues(t, uid, info.Sys().(*syscall.Stat_t).Uid)
	require.Equal(t, os.FileMode(0666), info.Mode().Perm())
	// Confirm that the second requester can start its worker and write here.
	require.NoError(t, writeFileAs(t.Context(), filepath.Join(dir, "other-file"), strings.NewReader("other"), requester, false))

	err = writeFileAs(t.Context(), path, strings.NewReader("replacement"), requester, true)
	assert.ErrorIs(t, err, os.ErrPermission)
	contents, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "original", string(contents))
}
