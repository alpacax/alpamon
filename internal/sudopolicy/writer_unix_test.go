//go:build !windows

package sudopolicy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func openTestWriter(t *testing.T, path, credential, retry string) (func(bool, int) error, bool, error) {
	t.Helper()
	registration, err := config.ReadServer(credential)
	require.NoError(t, err)
	registration.URL = config.NormalizeServerURL(registration.URL)
	return OpenWriter(path, credential, retry, *registration)
}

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
	credential := filepath.Join(dir, "registration")
	require.NoError(t, os.WriteFile(credential, []byte("[server]\nurl=https://target.invalid\nid=test-id\nkey=test-key\n"), 0600))
	write, _, err := openTestWriter(t, path, credential, retry)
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
	write, _, err := openTestWriter(t, path, credential, filepath.Join(dir, RetryFilename))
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
	write, _, err := openTestWriter(t, path, credential, retry)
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
	write, _, err := openTestWriter(t, path, credential, filepath.Join(dir, RetryFilename))
	require.Error(t, err)
	require.NotNil(t, write)
	require.NoError(t, os.Remove(lease))
	require.NoError(t, os.WriteFile(credential, []byte(registration+"[logging]\ndebug=true\n"), 0600))
	require.NoError(t, write(true, os.Geteuid()))
	assert.FileExists(t, path)
}

func TestPendingWriterAcceptsTrailingSlash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, Filename)
	lease := filepath.Join(dir, writerName)
	credential := filepath.Join(dir, "registration")
	const registration = "\nid=test-id\nkey=test-key\n"
	const baseURL = "[server]\nurl=https://example.invalid"
	require.NoError(t, os.WriteFile(credential, []byte(baseURL+registration), 0600))
	require.NoError(t, os.Mkdir(lease, 0700))
	write, _, err := openTestWriter(t, path, credential, filepath.Join(dir, RetryFilename))
	require.Error(t, err)
	require.NotNil(t, write)
	require.NoError(t, os.Remove(lease))
	require.NoError(t, os.WriteFile(credential, []byte(baseURL+"/"+registration), 0600))
	require.NoError(t, write(true, os.Geteuid()))
	assert.FileExists(t, path)
}

func TestActiveWriterRequiresCurrentRegistration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, Filename)
	credential := filepath.Join(dir, "registration")
	const registration = "[server]\nurl=https://example.invalid\nid=test-id\nkey="
	require.NoError(t, os.WriteFile(credential, []byte(registration+"old\n"), 0600))
	write, _, err := openTestWriter(t, path, credential, filepath.Join(dir, RetryFilename))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(credential, []byte(registration+"new\n"), 0600))
	require.NoError(t, write(true, os.Geteuid()))
	_, err = os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestOpenWriterRequiresLoadedRegistration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, Filename)
	credential := filepath.Join(dir, "registration")
	retry := filepath.Join(dir, RetryFilename)
	loaded := config.ServerConfig{URL: "https://example.invalid", ID: "test-id", Key: "old"}
	require.NoError(t, os.WriteFile(credential, []byte("[server]\nurl=https://example.invalid\nid=test-id\nkey=new\n"), 0600))
	write, blocked, err := OpenWriter(path, credential, retry, loaded)
	require.NoError(t, err)
	assert.Nil(t, write)
	assert.True(t, blocked)
	for _, lease := range []string{retry, filepath.Join(dir, writerName), filepath.Join(dir, fallbackName)} {
		_, err := os.Stat(lease)
		assert.ErrorIs(t, err, os.ErrNotExist)
	}
}

func TestRevokeWithMissingPolicyDirectoryRetiresStartupRetry(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	path := filepath.Join(data, Filename)
	retry := filepath.Join(dir, RetryFilename)
	credential := filepath.Join(dir, "registration")
	require.NoError(t, os.WriteFile(credential, []byte("[server]\nurl=https://example.invalid\nid=test-id\nkey=test-key\n"), 0600))
	write, _, err := openTestWriter(t, path, credential, retry)
	require.Error(t, err)
	require.NotNil(t, write)
	require.NoError(t, Revoke(path, retry))
	require.NoError(t, os.Mkdir(data, 0700))
	require.NoError(t, write(true, os.Geteuid()))
	for _, retired := range []string{path, retry, filepath.Join(data, writerName), filepath.Join(data, fallbackName)} {
		_, err = os.Stat(retired)
		assert.ErrorIs(t, err, os.ErrNotExist)
	}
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
	write, _, err := openTestWriter(t, path, credential, retry)
	require.Error(t, err)
	require.NotNil(t, write)
	require.Error(t, write(true, os.Geteuid()))
	assert.FileExists(t, path)
	require.NoError(t, os.Remove(child))
	require.NoError(t, write(true, os.Geteuid()))
	_, err = os.Stat(retry)
	assert.ErrorIs(t, err, os.ErrNotExist)
}
