//go:build !windows

package runner

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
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
	const service = "/system.slice/alpamon.service"
	const group = service + "/alpamon-command-retired"
	am := newTestAuthManager()
	am.addPIDCommandMapping(42, "retired", "alice", group)
	am.RemovePIDCommandMapping(42, "retired")
	for _, manager := range []*AuthManager{am, newTestAuthManager()} {
		manager.systemdGroup = service
		for _, tc := range []struct {
			path    string
			blocked bool
			want    bool
		}{
			{path: group},
			{path: group + "/worker"},
			{path: "/user.slice", want: true},
			{path: "/system.slice/alpamon-command-backup.service", want: true},
			{path: "/system.slice/alpamon-command-backup.service", blocked: true},
			{path: service + "/other/alpamon-command-worker", want: true},
		} {
			manager.UpdateBlockLocalSudo(tc.blocked)
			resolve := func(int, int, sudoPeerBinding) sudoIdentity {
				return sudoIdentity{group: tc.path, processUID: "1000"}
			}
			client, agent := net.Pipe()
			require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
			go manager.handleSudoRequestWithIdentity(agent, resolve)
			req := SudoApprovalRequest{Type: "sudo_approval", PID: 900, PPID: 901, RequestID: "900"}
			require.NoError(t, json.NewEncoder(client).Encode(req))
			var response SudoApprovalResponse
			require.NoError(t, json.NewDecoder(client).Decode(&response))
			require.NoError(t, client.Close())
			assert.Equal(t, tc.want, response.Approved, tc.path)
		}
	}
}

func TestLocalSudoPolicyRetriesAfterDirectoryLockFailure(t *testing.T) {
	for _, changed := range []bool{false, true} {
		name := "same registration"
		if changed {
			name = "replacement registration"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "data")
			unavailable := filepath.Join(root, "unavailable")
			path := filepath.Join(dir, sudopolicy.Filename)
			credential := filepath.Join(root, "registration")
			retry := filepath.Join(root, sudopolicy.RetryFilename)
			const registration = "[server]\nurl=https://example.invalid\nid=test-id\nkey="
			require.NoError(t, os.WriteFile(credential, []byte(registration+"original\n"), 0600))
			require.NoError(t, os.Mkdir(dir, 0700))
			require.NoError(t, sudopolicy.Store(path, "one", os.Geteuid()))
			require.NoError(t, os.Rename(dir, unavailable))

			am := newTestAuthManager()
			am.policyUID = os.Geteuid()
			am.loadLocalSudoPolicy(path, "one", credential, retry)
			client, agent := net.Pipe()
			defer func() { _ = client.Close() }()
			require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
			go am.handleSudoRequestWithIdentity(agent, func(int, int, sudoPeerBinding) sudoIdentity { return sudoIdentity{} })
			req := SudoApprovalRequest{Type: "sudo_approval", PID: 900, PPID: 901, RequestID: "900"}
			require.NoError(t, json.NewEncoder(client).Encode(req))
			var response SudoApprovalResponse
			require.NoError(t, json.NewDecoder(client).Decode(&response))
			assert.False(t, response.Approved)
			assert.Equal(t, "No Authority", response.Reason)

			require.NoError(t, os.Rename(unavailable, dir))
			if changed {
				require.NoError(t, os.WriteFile(credential, []byte(registration+"replacement\n"), 0600))
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]bool{"block_local_sudo": false})
			}))
			t.Cleanup(server.Close)
			previous := SwapAuthManager(am)
			defer SwapAuthManager(previous)
			syncAccessPolicy(&scheduler.Session{BaseURL: server.URL, Client: server.Client()})
			restarted := newTestAuthManager()
			restarted.loadLocalSudoPolicy(path, "one", credential, retry)
			assert.Equal(t, changed, restarted.blockLocalSudo)
			if !changed {
				_, err := os.Stat(path)
				assert.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
}

func TestRetiredCommandGroupDuringShutdown(t *testing.T) {
	for _, managed := range []bool{false, true} {
		for _, kind := range []string{"check_user", "sudo_approval"} {
			am := newTestAuthManager()
			am.sudoStopped = true
			if managed {
				am.systemdGroup = "/alpamon.service"
			}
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
