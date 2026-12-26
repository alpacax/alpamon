package transferio

import (
	"encoding/binary"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// accessEntries returns how many access control entries an open file has.
func accessEntries(t *testing.T, file *os.File) uint32 {
	t.Helper()
	var info unix.Stat_t
	// kauth_filesec: a magic number, two GUIDs, then the number of entries.
	const entryCount = 4 + 16 + 16
	security := make([]byte, 4096)
	size := uintptr(len(security))
	_, _, errno := syscall.Syscall6(unix.SYS_FSTAT64_EXTENDED, file.Fd(), uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Pointer(&security[0])), uintptr(unsafe.Pointer(&size)), 0, 0)
	require.Zero(t, errno)
	count := binary.LittleEndian.Uint32(security[entryCount:])
	if size <= entryCount || count == ^uint32(0) { // KAUTH_FILESEC_NOACL
		return 0
	}
	return count
}

func TestPrivateFileInheritsNoAccess(t *testing.T) {
	dir := t.TempDir()
	output, err := exec.Command("/bin/chmod", "+a", "everyone allow read,write,append,list,search,file_inherit,directory_inherit", dir).CombinedOutput()
	require.NoError(t, err, string(output))
	plain, err := os.OpenFile(dir+"/plain", os.O_CREATE|os.O_RDWR, 0600)
	require.NoError(t, err)
	defer func() { _ = plain.Close() }()
	require.NotZero(t, accessEntries(t, plain), "the directory passes nothing on")

	file, err := createUnlinked(dir, ".temporary")
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	assert.Zero(t, accessEntries(t, file))
	_, err = file.WriteString("content")
	require.NoError(t, err)
	_, err = os.Lstat(dir + "/.temporary")
	require.ErrorIs(t, err, os.ErrNotExist)
}
