//go:build !windows

package transferio

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestPublishByCopy(t *testing.T) {
	const body, replacement = "uploaded bytes", "replacement"
	for _, tc := range []struct {
		name     string
		conflict bool
		short    bool
		cancel   bool
		replace  bool
		wantErr  error
		wantBody string
	}{
		{name: "success", wantBody: body},
		{name: "destination appears before create", conflict: true, wantErr: os.ErrExist, wantBody: replacement},
		{name: "short copy", short: true, wantErr: io.ErrUnexpectedEOF},
		{name: "canceled copy", cancel: true, wantErr: context.Canceled},
		{name: "replacement during canceled copy", cancel: true, replace: true, wantErr: context.Canceled, wantBody: replacement},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			fd, err := OpenDirectoryForLookup(dir, 0)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, unix.Close(fd)) })
			path, staged := filepath.Join(dir, "file"), filepath.Join(dir, ".file-stage")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var publishing bool
			write := fileWrite{
				ctx: ctx, src: strings.NewReader(body), ready: io.Discard, status: io.Discard,
				progress: func(int) {
					if !publishing || !tc.cancel {
						return
					}
					if tc.replace {
						require.NoError(t, os.Remove(path))
						require.NoError(t, os.WriteFile(path, []byte(replacement), 0600))
					}
					cancel()
				},
			}
			ops := publishOperations{
				rename: func(int, string, string) error { return unix.ENOTSUP },
				link: func(int, string, int, string, int) error {
					publishing = true
					if tc.conflict {
						require.NoError(t, os.WriteFile(path, []byte(replacement), 0600))
					}
					if tc.short {
						require.NoError(t, os.Truncate(staged, int64(len(body)-1)))
					}
					return unix.EPERM
				},
			}
			err = write.stage(fd, path, "file", ".file-stage", 0600, ops)
			if tc.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.wantErr)
			}
			_, err = os.Lstat(staged)
			assert.ErrorIs(t, err, os.ErrNotExist)
			if tc.wantBody == "" {
				_, err := os.Lstat(path)
				assert.ErrorIs(t, err, os.ErrNotExist)
			} else {
				data, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, tc.wantBody, string(data))
			}
		})
	}
}

func TestRecoverCopiedDestinationChecksIdentity(t *testing.T) {
	for _, replace := range []bool{false, true} {
		dir := t.TempDir()
		path := filepath.Join(dir, "file")
		require.NoError(t, os.WriteFile(path, []byte("partial"), 0600))
		var parent, destination unix.Stat_t
		require.NoError(t, unix.Stat(dir, &parent))
		require.NoError(t, unix.Stat(path, &destination))
		var status bytes.Buffer
		require.NoError(t, reportCopyIdentity(&status, statIdentity(parent), statIdentity(destination)))
		identity, message := WriteWorkerStatus(status.String())
		require.NotEmpty(t, identity)
		assert.Empty(t, message)
		if replace {
			require.NoError(t, os.Rename(path, path+"-previous"))
			require.NoError(t, os.WriteFile(path, []byte("replacement"), 0600))
		}
		require.NoError(t, recoverCopiedDestination(path, identity))
		if replace {
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "replacement", string(data))
		} else {
			_, err := os.Stat(path)
			assert.ErrorIs(t, err, os.ErrNotExist)
		}
		_, _ = status.WriteString(copyPublished + "warning")
		identity, message = WriteWorkerStatus(status.String())
		assert.Empty(t, identity)
		assert.Equal(t, "warning", message)
	}
}

func TestPublishByCopyOnlyOnUnsupportedOperations(t *testing.T) {
	for _, tc := range []struct {
		name       string
		renameErr  error
		linkErr    error
		wantLinked bool
		wantCopied bool
		wantErr    error
	}{
		{name: "rename succeeds"},
		{name: "rename conflict", renameErr: unix.EEXIST, wantErr: unix.EEXIST},
		{name: "rename denied", renameErr: unix.EACCES, wantErr: unix.EACCES},
		{name: "link succeeds", renameErr: unix.EINVAL, wantLinked: true},
		{name: "link conflict", renameErr: unix.ENOSYS, linkErr: unix.EEXIST, wantLinked: true, wantErr: unix.EEXIST},
		{name: "link missing source", renameErr: unix.ENOTSUP, linkErr: unix.ENOENT, wantLinked: true, wantErr: unix.ENOENT},
		{name: "link crosses device", renameErr: unix.EOPNOTSUPP, linkErr: unix.EXDEV, wantLinked: true, wantCopied: true},
		{name: "links unsupported", renameErr: unix.ENOSYS, linkErr: unix.EOPNOTSUPP, wantLinked: true, wantCopied: true},
		{name: "link syscall unavailable", renameErr: unix.ENOTSUP, linkErr: unix.ENOSYS, wantLinked: true, wantCopied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var linked, copied bool
			ops := publishOperations{
				rename: func(int, string, string) error { return tc.renameErr },
				link: func(int, string, int, string, int) error {
					linked = true
					return tc.linkErr
				},
			}
			_, err := ops.publish(0, "staged", "destination", func() error {
				copied = true
				return nil
			})
			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.wantLinked, linked)
			assert.Equal(t, tc.wantCopied, copied)
		})
	}
}
