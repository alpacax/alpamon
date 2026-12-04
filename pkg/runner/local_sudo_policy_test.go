//go:build !windows

package runner

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/sudopolicy"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type offlinePolicyTransport struct{}

func (offlinePolicyTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("server unreachable")
}

func TestLocalSudoPolicyRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "local-sudo-blocked")
	start := func(workspace string) *AuthManager {
		am := newTestAuthManager()
		am.policyUID = os.Geteuid()
		am.loadLocalSudoPolicy(path, workspace, filepath.Join(filepath.Dir(path), "registration"), filepath.Join(filepath.Dir(path), sudopolicy.RetryFilename))
		previous := SwapAuthManager(am)
		defer SwapAuthManager(previous)
		syncAccessPolicy(&scheduler.Session{BaseURL: "https://workspace.invalid", Client: &http.Client{Transport: offlinePolicyTransport{}}})
		return am
	}
	am := start("one")
	require.False(t, am.blockLocalSudo)
	am.UpdateBlockLocalSudo(true)
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	am.UpdateBlockLocalSudo(true)
	again, err := os.Stat(path)
	require.NoError(t, err)
	assert.True(t, os.SameFile(info, again), "unchanged policy must preserve the inode")
	am = start("one")
	assert.True(t, am.blockLocalSudo)
	am.UpdateBlockLocalSudo(false)
	am = start("one")
	assert.False(t, am.blockLocalSudo)
	_, err = os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist)
	am.UpdateBlockLocalSudo(true)
	assert.False(t, start("two").blockLocalSudo)
	_, err = os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestLocalSudoPolicyPersistenceFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "local-sudo-blocked")
	am := newTestAuthManager()
	am.policyUID = os.Geteuid()
	am.loadLocalSudoPolicy(path, "one", filepath.Join(filepath.Dir(path), "registration"), filepath.Join(filepath.Dir(path), sudopolicy.RetryFilename))
	require.NoError(t, os.Mkdir(path, 0700))
	child := filepath.Join(path, "child")
	require.NoError(t, os.WriteFile(child, nil, 0600))
	am.UpdateBlockLocalSudo(true)
	assert.True(t, am.blockLocalSudo)
	am.UpdateBlockLocalSudo(false)
	assert.False(t, am.blockLocalSudo)
	require.NoError(t, os.Remove(child))
	am.UpdateBlockLocalSudo(false)
	_, err := os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist)

}

func TestRetiredCommandGroupSelection(t *testing.T) {
	const group = "/agent/alpamon-command-retired"
	am := newTestAuthManager()
	am.addPIDCommandMapping(42, "retired", "alice", group)
	am.RemovePIDCommandMapping(42, "retired")
	for _, manager := range []*AuthManager{am, newTestAuthManager()} {
		manager.systemdService = true
		for _, path := range []string{group, group + "/worker", "/user.slice"} {
			resolve := func(int, int, sudoPeerBinding) sudoIdentity { return sudoIdentity{group: path, processUID: "1000"} }
			client, agent := net.Pipe()
			require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
			go manager.handleSudoRequestWithIdentity(agent, resolve)
			req := SudoApprovalRequest{Type: "sudo_approval", PID: 900, PPID: 901, RequestID: "900"}
			require.NoError(t, json.NewEncoder(client).Encode(req))
			var response SudoApprovalResponse
			require.NoError(t, json.NewDecoder(client).Decode(&response))
			require.NoError(t, client.Close())
			assert.Equal(t, path == "/user.slice", response.Approved)
		}
	}
}

func TestRetiredCommandGroupDuringShutdown(t *testing.T) {
	for _, managed := range []bool{false, true} {
		for _, kind := range []string{"check_user", "sudo_approval"} {
			am := newTestAuthManager()
			am.sudoStopped = true
			am.systemdService = managed
			client, agent := net.Pipe()
			require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
			resolve := func(int, int, sudoPeerBinding) sudoIdentity {
				return sudoIdentity{group: "/alpamon.service/alpamon-command-retired", processUID: "1000"}
			}
			go am.handleSudoRequestWithIdentity(agent, resolve)
			req := SudoApprovalRequest{Type: kind, PID: 900, PPID: 901, RequestID: "900"}
			require.NoError(t, json.NewEncoder(client).Encode(req))
			if kind == "check_user" {
				var check IsAlpconResponse
				require.NoError(t, json.NewDecoder(client).Decode(&check))
				assert.Equal(t, managed, check.UnmatchedSession)
			} else {
				var approval SudoApprovalResponse
				require.NoError(t, json.NewDecoder(client).Decode(&approval))
				assert.Equal(t, !managed, approval.Approved)
			}
			require.NoError(t, client.Close())
		}
	}
}

func TestRevokedDaemonCannotPublishPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "local-sudo-blocked")
	am := newTestAuthManager()
	am.policyUID = os.Geteuid()
	am.loadLocalSudoPolicy(path, "one", filepath.Join(filepath.Dir(path), "registration"), filepath.Join(filepath.Dir(path), sudopolicy.RetryFilename))
	require.NoError(t, sudopolicy.Revoke(path, filepath.Join(filepath.Dir(path), sudopolicy.RetryFilename)))
	am.UpdateBlockLocalSudo(true)
	_, err := os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestLocalSudoPersistenceOutsideAuthLock(t *testing.T) {
	am := newTestAuthManager()
	am.policyWrite = func(value bool, owner int) error {
		if !am.mu.TryRLock() {
			t.Fatal("auth lock held during persistence")
		}
		defer am.mu.RUnlock()
		assert.Equal(t, value, am.blockLocalSudo)
		return nil
	}
	am.UpdateBlockLocalSudo(true)
	am.UpdateBlockLocalSudo(false)
}

func TestLocalSudoWriterInitializationRetry(t *testing.T) {
	for _, blocked := range []bool{true, false} {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "registration"), []byte("[server]\nurl=https://example.invalid\nid=test-id\nkey=registered\n"), 0600))
		path := filepath.Join(dir, sudopolicy.Filename)
		if !blocked {
			require.NoError(t, sudopolicy.Store(path, "one", os.Geteuid()))
		}
		lease := filepath.Join(dir, "local-sudo-writer")
		require.NoError(t, os.Mkdir(lease, 0700))
		am := newTestAuthManager()
		am.policyUID = os.Geteuid()
		runDir := filepath.Join(dir, "run")
		require.NoError(t, os.Mkdir(runDir, 0700))
		am.loadLocalSudoPolicy(path, "one", filepath.Join(dir, "registration"), sudopolicy.RetryPath(runDir))
		require.NoError(t, os.Remove(runDir))
		am.UpdateBlockLocalSudo(blocked)
		assert.True(t, am.policyDirty)
		require.NoError(t, os.Remove(lease))
		touched := time.Now().Add(time.Hour)
		require.NoError(t, os.Chtimes(filepath.Join(dir, "registration"), touched, touched))
		am.UpdateBlockLocalSudo(blocked)
		assert.False(t, am.policyDirty)
		saved, err := sudopolicy.Load(path, "one")
		require.NoError(t, err)
		assert.Equal(t, blocked, saved)
	}
}

func TestPendingLocalSudoWriterRequiresRegistration(t *testing.T) {
	for _, state := range []string{"retained", "removed", "replaced"} {
		dir := t.TempDir()
		path := filepath.Join(dir, sudopolicy.Filename)
		credential := filepath.Join(dir, "registration")
		retry := filepath.Join(dir, sudopolicy.RetryFilename)
		require.NoError(t, os.WriteFile(credential, []byte("[server]\nurl=https://example.invalid\nid=test-id\nkey=registered\n"), 0600))
		lease := filepath.Join(dir, "local-sudo-writer")
		require.NoError(t, os.Mkdir(lease, 0700))
		am := newTestAuthManager()
		am.policyUID = os.Geteuid()
		am.loadLocalSudoPolicy(path, "one", credential, retry)
		require.True(t, am.policyDirty)
		require.NoError(t, os.Remove(lease))
		switch state {
		case "retained":
			require.NoError(t, sudopolicy.Revoke(path, retry))
		case "replaced":
			replacement := filepath.Join(dir, "replacement")
			require.NoError(t, os.WriteFile(replacement, []byte("[server]\nurl=https://example.invalid\nid=test-id\nkey=new-registration\n"), 0600))
			require.NoError(t, os.Rename(replacement, credential))
		case "removed":
			require.NoError(t, os.Remove(credential))
		}
		am.UpdateBlockLocalSudo(true)
		_, err := os.Stat(path)
		assert.ErrorIs(t, err, os.ErrNotExist)
		_, err = os.Stat(lease)
		assert.ErrorIs(t, err, os.ErrNotExist)
	}
}
