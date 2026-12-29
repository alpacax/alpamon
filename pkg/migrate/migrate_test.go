package migrate

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/sudopolicy"
	"github.com/alpacax/alpamon/v2/internal/testutil"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setupTempDataDir reroutes dataDirFn at a temporary directory so MarkerPath
// resolves under t.TempDir(). The original function is restored on cleanup.
// Uses the atomic-backed setter so concurrently-running watchdog
// goroutines from prior tests don't race with the swap.
func setupTempDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	oldRunDir := policyRunDir
	policyRunDir = func() string { return dir }
	t.Cleanup(func() { policyRunDir = oldRunDir })
	orig := dataDirFnAtom.Load().(func() string)
	dataDirFnAtom.Store(func() string { return dir })
	t.Cleanup(func() { dataDirFnAtom.Store(orig) })
	return dir
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0600), "write %s", path)
}

func TestWritePending_AndLoadPending_RoundTrip(t *testing.T) {
	setupTempDataDir(t)

	st := &PendingState{
		BackupConfPath: "/tmp/alpamon.conf.bak.42",
		OldURL:         "https://a.example.com",
		NewURL:         "https://b.example.com",
		NewServerID:    "srv-xyz",
		NewServerKey:   "key-xyz",
		StartedAt:      time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(5 * time.Minute),
	}
	require.NoError(t, WritePending(st))

	got, err := LoadPending()
	require.NoError(t, err)
	require.NotNil(t, got, "LoadPending returned nil after WritePending")
	assert.Equal(t, st.NewURL, got.NewURL)
	assert.Equal(t, st.NewServerID, got.NewServerID)

	// No .tmp leftover after a successful atomic rename.
	testutil.AssertGone(t, MarkerPath()+".tmp", "expected marker .tmp to be cleaned up")
}

func TestLoadPending_NoFile_ReturnsNilNil(t *testing.T) {
	setupTempDataDir(t)
	got, err := LoadPending()
	require.NoError(t, err, "LoadPending on missing file")
	assert.Nil(t, got, "LoadPending on missing file must return a nil state")
}

func TestConfirm_RemovesMarkerAndBackup(t *testing.T) {
	dataDir := setupTempDataDir(t)
	confDir := t.TempDir()
	backup := filepath.Join(confDir, "alpamon.conf.bak.123")
	writeFile(t, backup, "old config")

	st := &PendingState{
		BackupConfPath: backup,
		NewURL:         "https://b.example.com",
		ExpiresAt:      time.Now().Add(5 * time.Minute),
	}
	require.NoError(t, WritePending(st))

	Confirm(st)

	testutil.AssertGone(t, MarkerPath(), "Confirm did not remove the marker")
	testutil.AssertGone(t, backup, "Confirm did not remove the backup")
	// Sanity: dataDir still exists.
	assert.DirExists(t, dataDir, "dataDir unexpectedly removed")
}

func TestConfirm_NilState_IsNoop(t *testing.T) {
	setupTempDataDir(t)
	assert.NotPanics(t, func() { Confirm(nil) })
}

func TestBackupConf_PreservesContentAndCleansUpOnNoError(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "alpamon.conf")
	content := "[server]\nurl=https://a.example.com\n"
	writeFile(t, src, content)

	backup, err := BackupConf(src)
	require.NoError(t, err)
	assert.NotEqual(t, src, backup, "backup path must differ from the source")

	got, err := os.ReadFile(backup)
	require.NoError(t, err, "read backup")
	assert.Equal(t, content, string(got), "backup content mismatch")
}

func TestWriteConfAtomic_GivenFileAtTheOldTmpName_WhenWritten_ThenItIsNotReused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits for others")
	}
	conf := filepath.Join(t.TempDir(), "alpamon.conf")
	require.NoError(t, os.WriteFile(conf+".new", []byte("leftover"), 0600))
	require.NoError(t, os.Chmod(conf+".new", 0644))

	require.NoError(t, WriteConfAtomic(conf, []byte("new content"), 0600))

	info, err := os.Stat(conf)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	content, err := os.ReadFile(conf)
	require.NoError(t, err)
	assert.Equal(t, "new content", string(content))
}

func TestWriteConfAtomic_GivenSymlinkToASibling_WhenWritten_ThenItsTargetStays(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs a privilege on Windows")
	}
	conf := filepath.Join(t.TempDir(), "alpamon.conf")
	require.NoError(t, os.WriteFile(conf+".new", []byte("old"), 0600))
	require.NoError(t, os.Symlink(conf+".new", conf))

	require.NoError(t, WriteConfAtomic(conf, []byte("new content"), 0600))

	info, err := os.Lstat(conf)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())
	content, err := os.ReadFile(conf + ".new")
	require.NoError(t, err)
	assert.Equal(t, "old", string(content))
}

func TestWriteConfAtomic_GivenConcurrentWriters_WhenWritten_ThenEachSucceedsAndOneWholeConfigStays(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows can refuse a rename while another one replaces the same file")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "alpamon.conf")
	const writers = 16
	errs := make([]error, writers)
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			errs[i] = WriteConfAtomic(conf, bytes.Repeat([]byte{byte('a' + i)}, 4096), 0600)
		})
	}
	wg.Wait()

	for _, err := range errs {
		assert.NoError(t, err)
	}
	content, err := os.ReadFile(conf)
	require.NoError(t, err)
	require.Len(t, content, 4096)
	assert.Equal(t, bytes.Repeat(content[:1], 4096), content)
}

func TestWriteConfAtomic_LeavesNoTmpFile(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "alpamon.conf")

	require.NoError(t, WriteConfAtomic(conf, []byte("new content"), 0600))

	got, err := os.ReadFile(conf)
	require.NoError(t, err, "read conf")
	assert.Equal(t, "new content", string(got))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "only the config may stay")
}

func TestRestoreBackup_RestoresContent(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "alpamon.conf.bak.1")
	dest := filepath.Join(dir, "alpamon.conf")
	writeFile(t, backup, "[server]\nold=true\n")
	writeFile(t, dest, "[server]\nnew=true\n")

	require.NoError(t, RestoreBackup(backup, dest))

	got, err := os.ReadFile(dest)
	require.NoError(t, err, "read dest")
	assert.Equal(t, "[server]\nold=true\n", string(got))
}

func TestRollback_RestoresConf(t *testing.T) {
	setupTempDataDir(t)
	confDir := t.TempDir()

	confPath := filepath.Join(confDir, "alpamon.conf")
	backupPath := filepath.Join(confDir, "alpamon.conf.bak.999")
	writeFile(t, backupPath, "[server]\nurl=https://a.example.com\n")
	writeFile(t, confPath, "[server]\nurl=https://b.example.com\n")

	st := &PendingState{
		BackupConfPath: backupPath,
		OldURL:         "https://a.example.com",
		NewURL:         "https://invalid.example.invalid", // unreachable on purpose
		NewServerID:    "srv-xyz",
		NewServerKey:   "key-xyz",
		StartedAt:      time.Now().Add(-10 * time.Minute),
		ExpiresAt:      time.Now().Add(-5 * time.Minute),
	}
	require.NoError(t, WritePending(st))

	// We deliberately do not assert on Rollback's return value: without
	// systemd, ScheduleSelfRestart fails and Rollback returns that error,
	// but the prior steps (restore + best-effort unregister) still ran.
	_ = Rollback(st, confPath, false, "")

	// Conf must be restored to backup content.
	got, err := os.ReadFile(confPath)
	require.NoError(t, err, "read conf")
	assert.Equal(t, "[server]\nurl=https://a.example.com\n", string(got), "conf not restored")
	// When ScheduleSelfRestart fails, the marker and backup must remain
	// so the next agent startup's watchdog can retry. This is the
	// post-review ordering: clean up durable state only after the restart
	// is queued.
	assert.FileExists(t, backupPath, "backup unexpectedly removed before restart was scheduled")
	assert.FileExists(t, MarkerPath(), "marker unexpectedly removed before restart was scheduled")
}

func TestRollbackPolicyCleanupFailureContinuesToRestart(t *testing.T) {
	dir := setupTempDataDir(t)
	lease := filepath.Join(dir, "local-sudo-writer")
	require.NoError(t, os.Mkdir(lease, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(lease, "entry"), nil, 0600))
	scheduled := false
	err := rollback(&PendingState{BackupConfPath: filepath.Join(dir, "missing")}, filepath.Join(dir, "alpamon.conf"), false, "", func(time.Duration) error { scheduled = true; return nil })
	require.NoError(t, err)
	assert.True(t, scheduled)

}

func TestRollbackKeepsOriginalSudoPolicyBeforeConfigSwap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("local sudo policy is Unix-only")
	}
	dir := setupTempDataDir(t)
	confPath := filepath.Join(dir, "alpamon.conf")
	const workspace = "https://source.example.invalid"
	writeFile(t, confPath, "[server]\nurl="+workspace+"/\nid=test-id\nkey=test-key\n[ssl]\nverify=true\n")
	backup, err := BackupConf(confPath)
	require.NoError(t, err)
	path := filepath.Join(dir, sudopolicy.Filename)
	require.NoError(t, sudopolicy.Store(path, workspace, os.Geteuid()))
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)
	require.NoError(t, WritePending(&PendingState{BackupConfPath: backup, OldURL: workspace + "/", NewURL: target.URL}))
	state, err := LoadPending()
	require.NoError(t, err)
	require.NotNil(t, state)
	require.NoError(t, rollback(state, confPath, true, "", func(time.Duration) error { return nil }))
	settings := config.LoadConfig([]string{confPath}, "", "")
	assert.Equal(t, workspace, settings.ServerURL)
	registration := config.ServerConfig{URL: settings.ServerURL, ID: settings.ID, Key: settings.Key}
	_, blocked, err := sudopolicy.OpenWriter(path, confPath, sudopolicy.RetryPath(policyRunDir()), registration)
	require.NoError(t, err)
	assert.True(t, blocked)
}

func TestRollback_TolerantOfMissingBackup(t *testing.T) {
	setupTempDataDir(t)
	confDir := t.TempDir()
	confPath := filepath.Join(confDir, "alpamon.conf")
	writeFile(t, confPath, "restored already")

	st := &PendingState{
		BackupConfPath: filepath.Join(confDir, "alpamon.conf.bak.gone"),
		NewURL:         "https://invalid.example.invalid",
		NewServerID:    "srv-xyz",
		NewServerKey:   "key-xyz",
		ExpiresAt:      time.Now().Add(-time.Minute),
	}
	require.NoError(t, WritePending(st))

	// With backup gone, the restore step is skipped (warn logged) and
	// the rest of Rollback runs. ScheduleSelfRestart still fails on CI,
	// so we only assert on the no-overwrite invariant.
	_ = Rollback(st, confPath, false, "")

	got, err := os.ReadFile(confPath)
	require.NoError(t, err, "read conf")
	assert.Equal(t, "restored already", string(got), "Rollback overwrote conf when backup was missing")
}

func TestRollback_NilState_ReturnsError(t *testing.T) {
	assert.Error(t, Rollback(nil, "/tmp/x", false, ""), "expected error from Rollback(nil)")
}

func TestStartWatchdog_FiresOnTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setupTempDataDir(t)

		st := &PendingState{
			BackupConfPath: "/tmp/whatever",
			NewURL:         "https://b.example.com",
			ExpiresAt:      time.Now().Add(1 * time.Second),
		}
		require.NoError(t, WritePending(st))

		var fired atomic.Int32
		done := make(chan struct{})
		ctx := t.Context()

		// Disarmed on the way out: the t.Fatal below would otherwise strand the watchdog on its timer, and the bubble would report that instead.
		disarm := StartWatchdog(ctx, st, func(_ *PendingState) {
			fired.Add(1)
			close(done)
		})
		defer disarm()

		select {
		case <-done:
			assert.Equal(t, int32(1), fired.Load(), "expected a single fire")
		case <-time.After(5 * time.Second):
			t.Fatal("watchdog did not fire within deadline")
		}
	})
}

func TestStartWatchdog_DoesNotFireAfterConfirm(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setupTempDataDir(t)

		st := &PendingState{
			BackupConfPath: "/tmp/whatever",
			NewURL:         "https://b.example.com",
			ExpiresAt:      time.Now().Add(3 * time.Second),
		}
		require.NoError(t, WritePending(st))

		var fired atomic.Int32
		ctx := t.Context()

		_ = StartWatchdog(ctx, st, func(_ *PendingState) {
			fired.Add(1)
		})

		// Confirm well before the timer would fire.
		time.Sleep(200 * time.Millisecond)
		Confirm(st)

		// Wait past the original deadline.
		time.Sleep(4 * time.Second)

		assert.Zero(t, fired.Load(), "watchdog fired despite Confirm")
	})
}

func TestStartWatchdog_FiresImmediatelyIfAlreadyExpired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setupTempDataDir(t)

		st := &PendingState{
			BackupConfPath: "/tmp/whatever",
			NewURL:         "https://b.example.com",
			ExpiresAt:      time.Now().Add(-time.Minute),
		}
		require.NoError(t, WritePending(st))

		done := make(chan struct{})
		ctx := t.Context()

		// Disarmed on the way out, for the same reason as the timeout test above.
		disarm := StartWatchdog(ctx, st, func(_ *PendingState) {
			close(done)
		})
		defer disarm()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("watchdog did not fire immediately for expired marker")
		}
	})
}

func TestStartWatchdog_CancelDisarmsBeforeTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setupTempDataDir(t)

		st := &PendingState{
			BackupConfPath: "/tmp/whatever",
			NewURL:         "https://b.example.com",
			ExpiresAt:      time.Now().Add(3 * time.Second),
		}
		require.NoError(t, WritePending(st))

		var fired atomic.Int32
		ctx := t.Context()

		cancelWatchdog := StartWatchdog(ctx, st, func(_ *PendingState) {
			fired.Add(1)
		})

		// Disarm before the timer would fire: mirrors the on-connect-success
		// path that races against the watchdog.
		time.Sleep(200 * time.Millisecond)
		cancelWatchdog()

		time.Sleep(4 * time.Second)
		assert.Zero(t, fired.Load(), "watchdog fired despite cancel")
	})
}

func TestStartWatchdog_StopsOnContextCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		setupTempDataDir(t)

		st := &PendingState{
			BackupConfPath: "/tmp/whatever",
			NewURL:         "https://b.example.com",
			ExpiresAt:      time.Now().Add(3 * time.Second),
		}
		require.NoError(t, WritePending(st))

		var fired atomic.Int32
		ctx, cancel := context.WithCancel(t.Context())

		_ = StartWatchdog(ctx, st, func(_ *PendingState) {
			fired.Add(1)
		})

		cancel()
		time.Sleep(4 * time.Second)

		assert.Zero(t, fired.Load(), "watchdog fired after ctx cancel")
	})
}

func TestBillingPointer(t *testing.T) {
	tests := []struct {
		name         string
		workspaceURL string
		want         string
	}{
		{
			name:         "managed console host renders a direct link",
			workspaceURL: "https://acme.us1.alpacon.io",
			want:         "https://alpacon.io/acme/settings/billing",
		},
		{
			name:         "managed console host with trailing slash and path",
			workspaceURL: "https://acme.eu1.alpacon.io/",
			want:         "https://alpacon.io/acme/settings/billing",
		},
		{
			name:         "self-hosted host renders words, not a URL",
			workspaceURL: "https://alpacon.example.com",
			want:         "Settings → Billing in your Alpacon console",
		},
		{
			name:         "bare alpacon.io (no workspace label) renders words",
			workspaceURL: "https://alpacon.io",
			want:         "Settings → Billing in your Alpacon console",
		},
		{
			name:         "unparsable URL renders words",
			workspaceURL: "://not a url",
			want:         "Settings → Billing in your Alpacon console",
		},
		{
			name:         "empty URL renders words",
			workspaceURL: "",
			want:         "Settings → Billing in your Alpacon console",
		},
		{
			name:         "plain HTTP on a managed host renders words, not a link",
			workspaceURL: "http://acme.us1.alpacon.io",
			want:         "Settings → Billing in your Alpacon console",
		},
		{
			name:         "managed host with a non-default port renders words, not a link",
			workspaceURL: "https://acme.us1.alpacon.io:8443",
			want:         "Settings → Billing in your Alpacon console",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, billingPointer(tt.workspaceURL))
		})
	}
}

func TestPlanLimitMessage(t *testing.T) {
	const managedURL = "https://acme.us1.alpacon.io"
	const managedRemedy = "plan limit reached: servers. If this host was registered before, delete the old server " +
		"entry first, then retry; otherwise remove a server you no longer use, or upgrade. " +
		"Upgrade: https://alpacon.io/acme/settings/billing. Talk to us: https://www.alpacax.com/alpacon/pricing"

	tests := []struct {
		name         string
		body         string
		workspaceURL string
		want         string
	}{
		{
			name:         "new envelope: gate plan, axis server, with next",
			body:         `{"code":"server_limit_exceeded","gate":"plan","axis":"server","next":"/api/workspaces/workspaces/42/entitlements/"}`,
			workspaceURL: managedURL,
			want:         managedRemedy,
		},
		{
			name:         "old-server gate-less body carries only code",
			body:         `{"code":"server_limit_exceeded"}`,
			workspaceURL: managedURL,
			want:         managedRemedy,
		},
		{
			name:         "self-hosted workspace renders words instead of a link",
			body:         `{"code":"server_limit_exceeded","gate":"plan","axis":"server"}`,
			workspaceURL: "https://alpacon.example.com",
			want: "plan limit reached: servers. If this host was registered before, delete the old server entry " +
				"first, then retry; otherwise remove a server you no longer use, or upgrade. " +
				"Upgrade: Settings → Billing in your Alpacon console. Talk to us: https://www.alpacax.com/alpacon/pricing",
		},
		{
			name:         "non-JSON body falls back to the generic line",
			body:         `<html>upstream proxy refused the request</html>`,
			workspaceURL: managedURL,
			want: "plan limit reached. Upgrade: https://alpacon.io/acme/settings/billing. " +
				"Talk to us: https://www.alpacax.com/alpacon/pricing",
		},
		{
			name:         "empty body falls back to the generic line",
			body:         ``,
			workspaceURL: managedURL,
			want: "plan limit reached. Upgrade: https://alpacon.io/acme/settings/billing. " +
				"Talk to us: https://www.alpacax.com/alpacon/pricing",
		},
		{
			name:         "feature lock (gate plan, no axis) falls back to the generic line",
			body:         `{"code":"workspace_enterprise_plan_required","gate":"plan"}`,
			workspaceURL: managedURL,
			want: "plan limit reached. Upgrade: https://alpacon.io/acme/settings/billing. " +
				"Talk to us: https://www.alpacax.com/alpacon/pricing",
		},
		{
			name:         "unrecognized gate-less code falls back to the generic line",
			body:         `{"code":"user_limit_exceeded"}`,
			workspaceURL: managedURL,
			want: "plan limit reached. Upgrade: https://alpacon.io/acme/settings/billing. " +
				"Talk to us: https://www.alpacax.com/alpacon/pricing",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := PlanLimitMessage([]byte(tt.body), tt.workspaceURL)
			assert.Equal(t, tt.want, got)
			if tt.body != "" {
				assert.NotContains(t, got, tt.body, "rendered message must never echo the raw response body")
			}
		})
	}
}
