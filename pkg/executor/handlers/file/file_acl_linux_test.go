package file

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDemotedWritePreservesDestinationACL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "output")
	require.NoError(t, os.WriteFile(path, []byte("original"), 0640))
	require.NoError(t, os.Chmod(path, 0640))

	// A named user's inherited read permission becomes effective if the
	// stager copies the old mode but retains the parent's access ACL.
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, entry := range []struct {
		tag, permission uint16
		id              uint32
	}{{1, 7, ^uint32(0)}, {2, 4, uint32(os.Geteuid() + 1)}, {4, 0, ^uint32(0)}, {16, 4, ^uint32(0)}, {32, 0, ^uint32(0)}} {
		acl = binary.LittleEndian.AppendUint16(acl, entry.tag)
		acl = binary.LittleEndian.AppendUint16(acl, entry.permission)
		acl = binary.LittleEndian.AppendUint32(acl, entry.id)
	}
	err := unix.Setxattr(dir, "system.posix_acl_default", acl, 0)
	if err == unix.ENOTSUP {
		t.Skip("filesystem does not support POSIX ACLs")
	}
	require.NoError(t, err)

	require.NoError(t, writeFileAs(t.Context(), path, strings.NewReader("replacement"), &syscall.SysProcAttr{}, true))
	got, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0640), got.Mode().Perm())
	_, err = unix.Getxattr(path, "system.posix_acl_access", nil)
	assert.ErrorIs(t, err, unix.ENODATA)
}
