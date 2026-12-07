//go:build !windows

package sudopolicy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRevokeClearsRetryBeforeLease(t *testing.T) {
	dir := t.TempDir()
	lease := filepath.Join(dir, writerName)
	retry := filepath.Join(dir, RetryFilename)
	require.NoError(t, os.Mkdir(lease, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(lease, "child"), nil, 0600))
	require.NoError(t, os.WriteFile(retry, []byte("pending"), 0600))
	require.Error(t, Revoke(filepath.Join(dir, Filename), retry))
	_, err := os.Stat(retry)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestRevokeExceptClearsTargetPolicyAndRetiresWriter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, Filename)
	retry := filepath.Join(dir, RetryFilename)
	write, _, err := OpenWriter(path, "target", filepath.Join(dir, "registration"), retry)
	require.NoError(t, err)
	require.NoError(t, write(true, os.Geteuid()))
	require.NoError(t, RevokeExcept(path, retry, "restored"))
	require.NoError(t, write(true, os.Geteuid()))
	_, err = os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestWriterRejectsChangedRegistrationContent(t *testing.T) {
	dir := t.TempDir()
	lease := filepath.Join(dir, writerName)
	credential := filepath.Join(dir, "registration")
	path := filepath.Join(dir, Filename)
	require.NoError(t, os.Mkdir(lease, 0700))
	require.NoError(t, os.WriteFile(credential, []byte("[server]\nurl=https://example.invalid\nid=test-id\nkey=first\n"), 0600))
	write, _, err := OpenWriter(path, "workspace", credential, filepath.Join(dir, RetryFilename))
	require.Error(t, err)
	require.NotNil(t, write)
	require.NoError(t, os.Remove(lease))
	require.NoError(t, os.WriteFile(credential, []byte("[server]\nurl=https://example.invalid\nid=test-id\nkey=other\n"), 0600))
	require.NoError(t, write(true, os.Geteuid()))
	_, err = os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestWriterRetriesRuntimeTokenFailure(t *testing.T) {
	dir := t.TempDir()
	lease := filepath.Join(dir, writerName)
	credential := filepath.Join(dir, "registration")
	retry := filepath.Join(dir, "runtime", RetryFilename)
	path := filepath.Join(dir, Filename)
	require.NoError(t, os.Mkdir(lease, 0700))
	require.NoError(t, os.WriteFile(credential, []byte("[server]\nurl=https://example.invalid\nid=test-id\nkey=registered\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Dir(retry), nil, 0600))
	write, _, err := OpenWriter(path, "workspace", credential, retry)
	require.Error(t, err)
	require.NotNil(t, write)
	require.NoError(t, os.Remove(filepath.Dir(retry)))
	require.NoError(t, os.Remove(lease))
	require.NoError(t, write(true, os.Geteuid()))
	assert.FileExists(t, path)
}

func TestRetryIgnoresUnrelatedConfigEdit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, Filename)
	lease := filepath.Join(dir, writerName)
	credential := filepath.Join(dir, "registration")
	const registration = "[server]\nurl=https://example.invalid\nid=test-id\nkey=test-key\n"
	require.NoError(t, os.WriteFile(credential, []byte(registration), 0600))
	require.NoError(t, os.Mkdir(lease, 0700))
	write, _, err := OpenWriter(path, "workspace", credential, filepath.Join(dir, RetryFilename))
	require.Error(t, err)
	require.NotNil(t, write)
	require.NoError(t, os.Remove(lease))
	require.NoError(t, os.WriteFile(credential, []byte(registration+"[logging]\ndebug=true\n"), 0600))
	require.NoError(t, write(true, os.Geteuid()))
	assert.FileExists(t, path)
}

func TestFallbackPublishesBeforeRuntimeCleanup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, Filename)
	credential := filepath.Join(dir, "registration")
	retry := filepath.Join(dir, RetryFilename)
	require.NoError(t, os.WriteFile(credential, []byte("[server]\nurl=https://example.invalid\nid=test-id\nkey=test-key\n"), 0600))
	require.NoError(t, os.Mkdir(retry, 0700))
	child := filepath.Join(retry, "child")
	require.NoError(t, os.WriteFile(child, nil, 0600))
	write, _, err := OpenWriter(path, "workspace", credential, retry)
	require.Error(t, err)
	require.NotNil(t, write)
	require.Error(t, write(true, os.Geteuid()))
	assert.FileExists(t, path)
	require.NoError(t, os.Remove(child))
	require.NoError(t, write(true, os.Geteuid()))
	_, err = os.Stat(retry)
	assert.ErrorIs(t, err, os.ErrNotExist)
}
