package system

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/pool"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/updater"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/alpacax/alpamon/v2/pkg/version"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The delayed actions hand the pool a job that sleeps delayedActionDelay, and
// Shutdown cannot interrupt a sleeping job. Neither span costs real time in a bubble.
const poolDrainWait = 5 * time.Second

// Fails the build ("constant -1 overflows uint") when the drain stops outlasting the
// delay. A runtime check would fire with the pool already running, and the bubble
// would bury it under the resulting deadlock. Blank so the unused linter reads it as
// the compile-time assertion it is.
const _ = uint(poolDrainWait - delayedActionDelay - 1)

// yumAlpamonRepoFile is the file the PackageCloud one-liner writes on an el9 host.
const yumAlpamonRepoFile = `[alpacax_alpamon]
name=alpacax_alpamon
baseurl=https://packagecloud.io/alpacax/alpamon/el/9/$basearch
repo_gpgcheck=1
gpgcheck=0
enabled=1

[alpacax_alpamon-source]
name=alpacax_alpamon-source
baseurl=https://packagecloud.io/alpacax/alpamon/el/9/SRPMS
enabled=1
`

const yumThirdPartyRepoFile = `# Docker CE
[docker-ce-stable]
name=Docker CE Stable
baseurl=https://download.docker.com/linux/rhel/$releasever/$basearch/stable
enabled=1

[docker-ce-test]
name=Docker CE Test
baseurl=https://download.docker.com/linux/rhel/$releasever/$basearch/test
enabled=0
`

type MockWSClient struct {
	RestartCalled          bool
	ShutDownCalled         bool
	RestartCollectorCalled bool
}

func (m *MockWSClient) Restart() {
	m.RestartCalled = true
}

func (m *MockWSClient) ShutDown() {
	m.ShutDownCalled = true
}

func (m *MockWSClient) RestartCollector() {
	m.RestartCollectorCalled = true
}

type MockVersionResolver struct {
	LatestVersion       string
	ChecksumsSHA256     string
	PamVersion          string
	InvalidatePamCalled bool
	GotProxy            string
	LatestCalls         int
}

func newMockVersionResolver() *MockVersionResolver {
	return &MockVersionResolver{LatestVersion: "v0.0.0-test", PamVersion: ""}
}

func (m *MockVersionResolver) GetLatestVersion(proxyURL string) (string, string) {
	m.LatestCalls++
	m.GotProxy = proxyURL
	return m.LatestVersion, m.ChecksumsSHA256
}

func (m *MockVersionResolver) GetPamVersion() string {
	return m.PamVersion
}

func (m *MockVersionResolver) InvalidatePamCache() {
	m.InvalidatePamCalled = true
}

type MockAPISession struct {
	mu               sync.Mutex
	DeleteCalls      []string
	DeleteStatusCode int
	DeleteErr        error
	PostCalls        []mockPost
	PostStatusCode   int
	PostErr          error
}

func (m *MockAPISession) Post(url string, rawBody any, timeout time.Duration) ([]byte, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.PostCalls = append(m.PostCalls, mockPost{URL: url, Body: rawBody})
	statusCode := m.PostStatusCode
	if statusCode == 0 {
		statusCode = 201
	}
	return nil, statusCode, m.PostErr
}

func (m *MockAPISession) posts() []mockPost {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]mockPost(nil), m.PostCalls...)
}

// MultipartRequest exists only to satisfy the APISession interface; SystemHandler
// never calls it. Tripwiring with panic makes any accidental future use loud
// instead of silently returning a fake success.
func (m *MockAPISession) MultipartRequest(ctx context.Context, url string, body io.Reader, contentType string, contentLength int64) ([]byte, int, error) {
	panic("MockAPISession.MultipartRequest: unexpected call (system handler should not invoke MultipartRequest)")
}

func (m *MockAPISession) Delete(url string, rawBody any, timeout time.Duration) ([]byte, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.DeleteCalls = append(m.DeleteCalls, url)
	statusCode := m.DeleteStatusCode
	if statusCode == 0 {
		statusCode = 204
	}
	return nil, statusCode, m.DeleteErr
}

func (m *MockAPISession) deleteCallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.DeleteCalls)
}

func (m *MockAPISession) lastDeleteURL() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.DeleteCalls) == 0 {
		return ""
	}
	return m.DeleteCalls[len(m.DeleteCalls)-1]
}

type mockPost struct {
	URL  string
	Body any
}

// Reports the zypper lock exit code for the first lockedRuns `zypper` commands,
// then defers to the mock, whose one fixed result per command cannot express
// "locked now, free on the retry".
type lockedThenFreeExecutor struct {
	*common.MockCommandExecutor
	lockedRuns int
	calls      int
}

func (e *lockedThenFreeExecutor) zypperLocked(args []string) bool {
	joined := strings.Join(args, " ")
	// `zypper lr` does not take the libzypp lock, measured on opensuse/leap:15.
	if !strings.Contains(joined, "zypper") || strings.Contains(joined, " lr ") {
		return false
	}
	e.calls++
	return e.calls <= e.lockedRuns
}

func (e *lockedThenFreeExecutor) Exec(ctx context.Context, args []string, username, groupname string, env map[string]string, timeout time.Duration) (int, string, error) {
	if e.zypperLocked(args) {
		return 7, "System management is locked by the application with pid 1234", errors.New("exit status 7")
	}
	return e.MockCommandExecutor.Exec(ctx, args, username, groupname, env, timeout)
}

func (e *lockedThenFreeExecutor) RunAsUser(ctx context.Context, username string, name string, args ...string) (int, string, error) {
	if e.zypperLocked(args) {
		return 7, "System management is locked by the application with pid 1234", errors.New("exit status 7")
	}
	return e.MockCommandExecutor.RunAsUser(ctx, username, name, args...)
}

// Answers the rpm version probe with before on the first call and after on the
// rest, so an upgrade that zypper reported as successful can be shown to have
// moved the package or not.
type versionSteppingExecutor struct {
	*common.MockCommandExecutor
	before, after string
	probes        int
}

func (e *versionSteppingExecutor) RunAsUser(ctx context.Context, username string, name string, args ...string) (int, string, error) {
	if name == "rpm" {
		e.probes++
		if e.probes == 1 {
			return 0, e.before, nil
		}
		return 0, e.after, nil
	}
	return e.MockCommandExecutor.RunAsUser(ctx, username, name, args...)
}

// TestMain points aptSourcesDir and the updater's yum and upgrade lock paths at an empty temp dir for the
// whole package run, so tests never read the host's apt sources or yum config or create /run/alpamon.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "alpamon-pkg-sources")
	if err != nil {
		panic(err)
	}
	aptSourcesDir = dir
	updater.YumReposDirs = []string{dir}
	updater.YumBinary = filepath.Join(dir, "missing-yum")
	updater.DnfConfFile = filepath.Join(dir, "missing-dnf.conf")
	updater.YumConfFile = filepath.Join(dir, "missing-yum.conf")
	updater.UpgradeLockPath = filepath.Join(dir, "upgrade.lock")
	restore := updater.OverrideMarkerDir(dir)
	code := m.Run()
	restore()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// drainThen waits the scheduled job out before checking it landed, because a
// fire-and-forget action has not run when the handler returns. Shutdown closes the
// job queue, so the check rides on the drain rather than being a second call.
//
// Register it after the context manager's own Shutdown so LIFO drains the pool first.
// The other order cancels poolCtx with the job still sleeping, and holds today only
// because time.Sleep ignores the context and so does MockCommandExecutor.
func drainThen(t *testing.T, p *pool.Pool, check func()) func() {
	t.Helper()
	return func() {
		require.NoError(t, p.Shutdown(poolDrainWait))
		check()
	}
}

func TestSystemHandler_Name(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
	assert.Equal(t, common.System.String(), handler.Name())
}

func TestSystemHandler_Commands(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
	commands := handler.Commands()

	expected := []string{
		common.Upgrade.String(),
		common.Restart.String(),
		common.Quit.String(),
		common.Reboot.String(),
		common.Shutdown.String(),
		common.Update.String(),
		common.ByeBye.String(),
	}

	assert.Equal(t, expected, commands)
}

func TestSystemHandler_Restart_Collector(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
	ctx := context.Background()

	args := &common.CommandArgs{
		Target: "collector",
	}

	exitCode, output, err := handler.Execute(ctx, common.Restart.String(), args)

	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)
	assert.True(t, mockWS.RestartCollectorCalled)
	assert.Contains(t, output, "restarted")
}

func TestSystemHandler_Restart_Default(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockExec := common.NewMockCommandExecutor(t)
		mockWS := &MockWSClient{}
		ctxManager := agent.NewContextManager()
		workerPool := pool.NewPool(2, 10)
		defer ctxManager.Shutdown()
		defer drainThen(t, workerPool, func() {
			assert.True(t, mockWS.RestartCalled, "the scheduled restart never fired")
		})()

		handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
		ctx := context.Background()

		args := &common.CommandArgs{}

		exitCode, output, err := handler.Execute(ctx, common.Restart.String(), args)

		require.NoError(t, err)
		assert.Equal(t, 0, exitCode)
		assert.Contains(t, output, "restart")
	})
}

func TestSystemHandler_Restart_Alpamon(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockExec := common.NewMockCommandExecutor(t)
		mockWS := &MockWSClient{}
		ctxManager := agent.NewContextManager()
		workerPool := pool.NewPool(2, 10)
		defer ctxManager.Shutdown()
		defer drainThen(t, workerPool, func() {
			assert.True(t, mockWS.RestartCalled, "the scheduled restart never fired")
		})()

		handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
		ctx := context.Background()

		args := &common.CommandArgs{
			Target: "alpamon",
		}

		exitCode, output, err := handler.Execute(ctx, common.Restart.String(), args)

		require.NoError(t, err)
		assert.Equal(t, 0, exitCode)
		assert.Contains(t, output, "restart")
	})
}

func TestSystemHandler_Quit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockExec := common.NewMockCommandExecutor(t)
		mockWS := &MockWSClient{}
		ctxManager := agent.NewContextManager()
		workerPool := pool.NewPool(2, 10)
		defer ctxManager.Shutdown()
		defer drainThen(t, workerPool, func() {
			assert.True(t, mockWS.ShutDownCalled, "the scheduled quit never fired")
		})()

		handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
		ctx := context.Background()

		args := &common.CommandArgs{}

		exitCode, output, err := handler.Execute(ctx, common.Quit.String(), args)

		require.NoError(t, err)
		assert.Equal(t, 0, exitCode)
		assert.Contains(t, output, "shutdown")
	})
}

func TestSystemHandler_Reboot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockExec := common.NewMockCommandExecutor(t)
		mockWS := &MockWSClient{}
		ctxManager := agent.NewContextManager()
		workerPool := pool.NewPool(2, 10)
		defer ctxManager.Shutdown()
		defer drainThen(t, workerPool, func() {
			assert.True(t, mockExec.Invoked("reboot"), "the scheduled reboot never ran")
		})()

		handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
		ctx := context.Background()

		args := &common.CommandArgs{}

		exitCode, output, err := handler.Execute(ctx, common.Reboot.String(), args)

		require.NoError(t, err)
		assert.Equal(t, 0, exitCode)
		assert.Contains(t, output, "reboot")
	})
}

func TestSystemHandler_Shutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockExec := common.NewMockCommandExecutor(t)
		mockWS := &MockWSClient{}
		ctxManager := agent.NewContextManager()
		workerPool := pool.NewPool(2, 10)
		defer ctxManager.Shutdown()
		defer drainThen(t, workerPool, func() {
			assert.True(t, mockExec.Invoked("shutdown"), "the scheduled shutdown never ran")
		})()

		handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
		ctx := context.Background()

		args := &common.CommandArgs{}

		exitCode, output, err := handler.Execute(ctx, common.Shutdown.String(), args)

		require.NoError(t, err)
		assert.Equal(t, 0, exitCode)
		assert.Contains(t, output, "shutdown")
	})
}

func TestSystemHandler_UnknownCommand(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
	ctx := context.Background()

	args := &common.CommandArgs{}

	exitCode, _, err := handler.Execute(ctx, "unknown_command", args)

	assert.Equal(t, 1, exitCode)
	assert.ErrorContains(t, err, "unknown system command")
}

func TestSystemHandler_Validate(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)

	testCases := []struct {
		name string
		cmd  string
		args *common.CommandArgs
	}{
		{"upgrade", common.Upgrade.String(), &common.CommandArgs{}},
		{"restart", common.Restart.String(), &common.CommandArgs{Target: "alpamon"}},
		{"quit", common.Quit.String(), &common.CommandArgs{}},
		{"reboot", common.Reboot.String(), &common.CommandArgs{}},
		{"shutdown", common.Shutdown.String(), &common.CommandArgs{}},
		{"update", common.Update.String(), &common.CommandArgs{}},
		{"byebye", common.ByeBye.String(), &common.CommandArgs{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := handler.Validate(tc.cmd, tc.args)
			assert.NoError(t, err)
		})
	}
}

func TestSystemHandler_PoolShutdown(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
	ctx := context.Background()

	_ = workerPool.Shutdown(100 * time.Millisecond)
	ctxManager.Shutdown()

	args := &common.CommandArgs{
		Target: "alpamon",
	}

	exitCode, output, err := handler.Execute(ctx, common.Restart.String(), args)

	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)
	assert.Contains(t, output, "restart")
}

func TestSystemHandler_Upgrade_UpToDate(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockVersions := &MockVersionResolver{
		LatestVersion: version.Version, // same as current -> up-to-date
		PamVersion:    "",
	}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
	ctx := context.Background()

	args := &common.CommandArgs{}

	exitCode, output, err := handler.Execute(ctx, common.Upgrade.String(), args)

	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)
	assert.Contains(t, output, "up-to-date")
}

func findLastExecuted(mockExec *common.MockCommandExecutor, name string) *common.ExecutedCommand {
	cmds := mockExec.GetExecutedCommands()
	for i := len(cmds) - 1; i >= 0; i-- {
		if cmds[i].Name == name {
			return &cmds[i]
		}
	}
	return nil
}

// findExecutedAptInstall is findLastExecuted narrowed to apt-get install, past the per-source updates.
func findExecutedAptInstall(mockExec *common.MockCommandExecutor) *common.ExecutedCommand {
	cmds := mockExec.GetExecutedCommands()
	for i := len(cmds) - 1; i >= 0; i-- {
		if cmds[i].Name == "apt-get" && len(cmds[i].Args) > 0 && cmds[i].Args[0] == "install" {
			return &cmds[i]
		}
	}
	return nil
}

// TestSystemHandler_Upgrade_PackageProxy verifies that a package_proxy in the
// upgrade payload reaches both the version lookup and the environment of the
// spawned package-manager shell, and that no_proxy shields the Alpacon server
// host, IMDS, and localhost.
func TestSystemHandler_Upgrade_PackageProxy(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9"} // differs from version.Version -> needAlpamon
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)

	originalPlatformLike := utils.PlatformLike
	utils.SetPlatformLike("debian")
	t.Cleanup(func() { utils.SetPlatformLike(originalPlatformLike) })
	setPackageManagerAndID(t, utils.PkgApt, "")

	originalServerURL := config.GlobalSettings.ServerURL
	config.GlobalSettings.ServerURL = "https://console.example.com"
	t.Cleanup(func() { config.GlobalSettings.ServerURL = originalServerURL })

	const proxy = "http://proxy.internal:3128"
	args := &common.CommandArgs{PackageProxy: proxy}

	exitCode, _, err := handler.Execute(context.Background(), common.Upgrade.String(), args)
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)
	assert.Equal(t, proxy, mockVersions.GotProxy, "the version lookup must use the proxy")

	install := findExecutedAptInstall(mockExec)
	require.NotNil(t, install, "an apt-get install must be spawned")
	assert.Equal(t, "root", install.User)
	for _, key := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"} {
		assert.Equal(t, proxy, install.Env[key], "env %s", key)
	}
	for _, key := range []string{"no_proxy", "NO_PROXY"} {
		noProxy := install.Env[key]
		for _, excluded := range []string{"localhost", "127.0.0.1", "169.254.169.254", "fd00:ec2::254", "metadata.google.internal", "console.example.com"} {
			assert.Contains(t, noProxy, excluded, "env %s must exclude it", key)
		}
	}

	var updateCmd *common.ExecutedCommand
	for _, c := range mockExec.GetExecutedCommands() {
		if c.Name == "apt-get" && len(c.Args) > 0 && c.Args[0] == "update" {
			updateCmd = &c
			break
		}
	}
	require.NotNil(t, updateCmd, "the apt-get update must be executed")
	for _, key := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"} {
		assert.Equal(t, proxy, updateCmd.Env[key], "update env %s", key)
	}
}

// TestSystemHandler_Upgrade_NoPackageProxy pins backward compatibility: an
// upgrade payload without package_proxy spawns the shell with no proxy
// environment override.
func TestSystemHandler_Upgrade_NoPackageProxy(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9"}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)

	originalPlatformLike := utils.PlatformLike
	utils.SetPlatformLike("debian")
	t.Cleanup(func() { utils.SetPlatformLike(originalPlatformLike) })
	setPackageManagerAndID(t, utils.PkgApt, "")

	exitCode, _, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)
	assert.Empty(t, mockVersions.GotProxy, "the version lookup must go direct")

	install := findExecutedAptInstall(mockExec)
	require.NotNil(t, install, "an apt-get install must be spawned")
	assert.Empty(t, install.Env, "no env override without package_proxy")
}

// TestSystemHandler_Upgrade_InvalidPackageProxy verifies that an invalid
// package_proxy is treated as absent consistently: the version lookup goes
// direct AND no proxy environment is injected into the root shell.
func TestSystemHandler_Upgrade_InvalidPackageProxy(t *testing.T) {
	for name, proxy := range map[string]string{
		"parse error":        "http://[::1",
		"missing host":       "not a url",
		"unsupported scheme": "ftp://proxy.internal:21",
	} {
		t.Run(name, func(t *testing.T) {
			mockExec := common.NewMockCommandExecutor(t)
			mockWS := &MockWSClient{}
			ctxManager := agent.NewContextManager()
			workerPool := pool.NewPool(2, 10)
			defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
			defer ctxManager.Shutdown()

			mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", GotProxy: "sentinel"}
			handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)

			originalPlatformLike := utils.PlatformLike
			utils.SetPlatformLike("debian")
			t.Cleanup(func() { utils.SetPlatformLike(originalPlatformLike) })
			setPackageManagerAndID(t, utils.PkgApt, "")

			exitCode, _, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{PackageProxy: proxy})
			require.NoError(t, err)
			assert.Equal(t, 0, exitCode)
			assert.Empty(t, mockVersions.GotProxy, "the version lookup must go direct")

			install := findExecutedAptInstall(mockExec)
			require.NotNil(t, install, "an apt-get install must be spawned")
			assert.Empty(t, install.Env, "no env override for invalid proxy %q", proxy)
		})
	}
}

func TestSystemHandler_Upgrade_VersionLookupFailureProceeds(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockVersions := &MockVersionResolver{LatestVersion: ""} // lookup failure
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)

	originalPlatformLike := utils.PlatformLike
	utils.SetPlatformLike("debian")
	t.Cleanup(func() { utils.SetPlatformLike(originalPlatformLike) })
	setPackageManagerAndID(t, utils.PkgApt, "")

	exitCode, _, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	require.NoError(t, err, "a version lookup failure must be non-fatal")
	assert.Equal(t, 0, exitCode)

	install := findExecutedAptInstall(mockExec)
	require.NotNil(t, install, "the upgrade must proceed despite the lookup failure")
	assert.Contains(t, install.Args, "alpamon")
}

// TestSystemHandler_Upgrade_VersionLookupFailureSelfUpdate pins the non-linux
// behavior: self-update needs a concrete target version, so a failed lookup
// still fails the upgrade on darwin/windows (no package manager to delegate to).
func TestSystemHandler_Upgrade_VersionLookupFailureSelfUpdate(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, &MockVersionResolver{LatestVersion: ""}, nil)

	var called bool
	handler.selfUpdateFn = func(_ context.Context, _ string, _ updater.Options) error {
		called = true
		return nil
	}

	originalPlatformLike := utils.PlatformLike
	utils.SetPlatformLike("darwin")
	t.Cleanup(func() { utils.SetPlatformLike(originalPlatformLike) })
	setPackageManagerAndID(t, utils.PkgBrew, "")

	exitCode, output, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	require.ErrorContains(t, err, "failed to retrieve the latest Alpamon version from the package host")
	assert.Equal(t, 1, exitCode)
	assert.False(t, called, "self-update must not run without a target version")
	assert.Contains(t, output, "Failed to retrieve the latest Alpamon version from the package host.")
}

func TestSystemHandler_Update(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
	ctx := context.Background()

	args := &common.CommandArgs{}

	// This test depends on the actual platform
	exitCode, output, err := handler.Execute(ctx, common.Update.String(), args)

	require.NoError(t, err)
	assert.Contains(t, []int{0, 1}, exitCode)
	if exitCode == 1 {
		assert.NotEmpty(t, output, "an unsupported platform must say so")
	}
}

func TestSystemHandler_Uninstall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockExec := common.NewMockCommandExecutor(t)
		mockWS := &MockWSClient{}
		ctxManager := agent.NewContextManager()
		workerPool := pool.NewPool(2, 10)
		defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
		defer ctxManager.Shutdown()

		handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
		ctx := context.Background()

		// A leaked executeUninstall reads utils.PlatformLike after the test ends and
		// races with SetPlatformLike in later ones, so drain its goroutine here.
		handler.uninstallDelay = 0
		done := make(chan struct{})
		handler.uninstallDone = done

		args := &common.CommandArgs{}

		exitCode, output, err := handler.Execute(ctx, common.ByeBye.String(), args)

		require.NoError(t, err)
		assert.Equal(t, 0, exitCode)
		assert.Contains(t, output, "uninstall")

		// No wall-clock guard: with a nil apiSession this path takes no network, file or process wait, so the bubble can bound it.
		<-done
		assert.True(t, mockWS.ShutDownCalled, "the agent must shut itself down once the uninstall is scheduled")
	})
}

// TestSystemHandler_UnregisterFromConsole_CallsDelete verifies that byebye
// hits DELETE /api/servers/servers/-/unregister/ so the console drops the
// server record before the local package is purged. Exercising
// unregisterFromConsole directly avoids touching the executeUninstall path,
// which would invoke real package managers on the host.
func TestSystemHandler_UnregisterFromConsole_CallsDelete(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockSession := &MockAPISession{}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), mockSession)

	handler.unregisterFromConsole()

	require.Equal(t, 1, mockSession.deleteCallCount())
	assert.Equal(t, unregisterURL, mockSession.lastDeleteURL())
}

// TestSystemHandler_UnregisterFromConsole_NilSession ensures the helper is a
// no-op when the API session is absent, so tests and unusual startup paths
// don't panic.
func TestSystemHandler_UnregisterFromConsole_NilSession(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)

	// Must not panic.
	handler.unregisterFromConsole()
}

// TestSystemHandler_UnregisterFromConsole_NonSuccessStatus pins the best-effort
// behavior on a non-2xx response: the helper must log and return cleanly
// without panicking or aborting the surrounding uninstall sequence. Without
// this test a future refactor could silently turn the warn-and-continue branch
// into an error path that bricks local uninstall on any console hiccup.
func TestSystemHandler_UnregisterFromConsole_NonSuccessStatus(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockSession := &MockAPISession{DeleteStatusCode: 500}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), mockSession)

	handler.unregisterFromConsole()

	require.Equal(t, 1, mockSession.deleteCallCount())
}

// TestSystemHandler_UnregisterFromConsole_DeleteError pins the best-effort
// behavior on a transport-level failure (network down, DNS error, etc.): the
// helper must log and return cleanly so the local package purge still runs.
// Pairs with NonSuccessStatus above.
func TestSystemHandler_UnregisterFromConsole_DeleteError(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockSession := &MockAPISession{DeleteErr: errors.New("network unreachable")}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), mockSession)

	handler.unregisterFromConsole()

	require.Equal(t, 1, mockSession.deleteCallCount())
}

// Both axes are set explicitly. PkgNone is a non-empty sentinel, so a
// zero-value PackageManager would hit the unsupported branch, not pass here.
func TestSystemHandler_Upgrade_SelfUpdate(t *testing.T) {
	for _, tc := range []struct {
		name           string
		platformLike   string
		packageManager string
		runningVersion string
	}{
		{"darwin", "darwin", utils.PkgBrew, "dev"},
		{"windows", "windows", utils.PkgNone, "dev"},
		{"newer stable pointer", "darwin", utils.PkgBrew, "2.10.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mockExec := common.NewMockCommandExecutor(t)
				mockWS := &MockWSClient{}
				ctxManager := agent.NewContextManager()
				workerPool := pool.NewPool(2, 10)
				defer ctxManager.Shutdown()
				defer drainThen(t, workerPool, func() {
					assert.True(t, mockWS.RestartCalled, "the restart scheduled after a self-update never fired")
				})()

				setVersion(t, tc.runningVersion)
				mockVersions := &MockVersionResolver{
					LatestVersion:   "v2.11.0",
					ChecksumsSHA256: strings.Repeat("ab", 32),
				}
				handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)

				var called bool
				var gotVersion string
				var gotOptions updater.Options
				handler.selfUpdateFn = func(_ context.Context, v string, opts updater.Options) error {
					called = true
					gotVersion = v
					gotOptions = opts
					return nil
				}

				originalPlatformLike := utils.PlatformLike
				utils.SetPlatformLike(tc.platformLike)
				t.Cleanup(func() { utils.SetPlatformLike(originalPlatformLike) })
				setPackageManagerAndID(t, tc.packageManager, "")

				const proxy = "http://proxy.example:3128"
				exitCode, output, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{PackageProxy: proxy})

				require.NoError(t, err)
				assert.True(t, called, "selfUpdateFn must be called on %s", tc.platformLike)
				assert.Equal(t, "v2.11.0", gotVersion)
				assert.Equal(t, proxy, mockVersions.GotProxy)
				assert.Equal(t, mockVersions.ChecksumsSHA256, gotOptions.ChecksumsSHA256)
				assert.Equal(t, 0, exitCode)
				assert.NotContains(t, output, "not supported", "%s must route to self-update", tc.platformLike)
			})
		})
	}
}

// TestSystemHandler_SelfUpdate_AlreadyInProgress: a concurrent self-update is a benign no-op—exit 0, no error, no second restart.
func TestSystemHandler_SelfUpdate_AlreadyInProgress(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, &MockVersionResolver{}, nil)
	handler.selfUpdateFn = func(_ context.Context, _ string, _ updater.Options) error {
		return updater.ErrSelfUpdateInProgress
	}

	exitCode, output, err := handler.selfUpdate(context.Background(), "v9.9.9", updater.Options{})

	require.NoError(t, err, "in-progress must not surface as an error")
	assert.Equal(t, 0, exitCode)
	assert.Contains(t, output, "already in progress")
	assert.False(t, mockWS.RestartCalled, "the in-progress path must not schedule a restart")
}

// TestSystemHandler_SelfUpdate_RestartScheduleFails: a successful update whose restart
// can't be scheduled reports a manual-restart failure and fires no restart. The latch
// release on this branch is asserted in the updater package.
func TestSystemHandler_SelfUpdate_RestartScheduleFails(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer ctxManager.Shutdown()
	// Shut the pool down up front so scheduleDelayedAction's Submit fails.
	require.NoError(t, workerPool.Shutdown(1*time.Second))

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, &MockVersionResolver{}, nil)
	handler.selfUpdateFn = func(_ context.Context, _ string, _ updater.Options) error {
		return nil // update succeeded
	}

	exitCode, output, err := handler.selfUpdate(context.Background(), "v9.9.9", updater.Options{})

	require.Error(t, err)
	assert.Equal(t, 1, exitCode)
	assert.Contains(t, output, "manually")
	assert.False(t, mockWS.RestartCalled, "restart must not fire when scheduling failed")
}

func setPackageManagerAndID(t *testing.T, pkgManager, platformID string) {
	t.Helper()
	origPM := utils.PackageManager
	origID := utils.PlatformID
	utils.SetPackageManager(pkgManager)
	utils.SetPlatformID(platformID)
	t.Cleanup(func() {
		utils.SetPackageManager(origPM)
		utils.SetPlatformID(origID)
	})
}

func setAptSourcesDir(t *testing.T, dir string) {
	t.Helper()
	orig := aptSourcesDir
	aptSourcesDir = dir
	t.Cleanup(func() { aptSourcesDir = orig })
}

// openSUSE/SLES report platform_like=rhel but must run zypper locally, which is
// why PackageManager is a separate axis.
func TestSystemHandler_Upgrade_UsesZypper(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)

	setPackageManagerAndID(t, utils.PkgZypper, "opensuse-leap")

	exitCode, _, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	require.NoError(t, err)
	require.Equal(t, 0, exitCode)

	refreshedAt, updatedAt := -1, -1
	for i, c := range mockExec.GetExecutedCommands() {
		joined := c.Name + " " + strings.Join(c.Args, " ")
		if strings.Contains(joined, "zypper --non-interactive refresh") {
			refreshedAt = i
		}
		if strings.Contains(joined, "zypper --non-interactive update alpamon") {
			updatedAt = i
		}
		assert.NotContains(t, joined, "yum ", "a zypper host must not run yum")
		assert.NotContains(t, joined, "apt-get ", "a zypper host must not run apt")
	}
	require.GreaterOrEqual(t, updatedAt, 0, "a zypper update command must run, got %+v", mockExec.GetExecutedCommands())
	// Against stale metadata a bare `update` exits 0 without upgrading, so the
	// refresh must survive refactors.
	assert.GreaterOrEqual(t, refreshedAt, 0, "a zypper refresh command must run, got %+v", mockExec.GetExecutedCommands())
	assert.LessOrEqual(t, refreshedAt, updatedAt, "the update must be preceded by a refresh, got %+v", mockExec.GetExecutedCommands())
	assert.Nil(t, findLastExecuted(mockExec, "sh"), "the zypper update must not go through a shell")
}

// One unreachable repo anywhere on the host exits an unscoped refresh 4, so the
// chained update never runs. Scoping both halves to alpamon's own repo is what
// keeps a dead third-party repo from making the agent unupgradable.
func TestSystemHandler_Upgrade_ScopesZypperToAlpamonRepo(t *testing.T) {
	const alpamonSection = "[alpamon]\nenabled=1\nautorefresh=1\nbaseurl=https://packagecloud.io/alpacax/alpamon/rpm_any/rpm_any/$basearch\n"
	const deadSection = "[deadrepo]\nenabled=1\nautorefresh=0\nbaseurl=http://dead.invalid.example/repo\n"

	tests := []struct {
		name        string
		repoExport  string
		wantRefresh string
	}{
		{
			name:        "refresh is scoped to the resolved alias",
			repoExport:  deadSection + "\n" + alpamonSection,
			wantRefresh: "zypper --non-interactive refresh alpamon",
		},
		{
			name:        "operator alias is honored",
			repoExport:  "[alpacax-alpamon]\nenabled=1\nbaseurl=https://packagecloud.io/alpacax/alpamon/rpm_any/rpm_any/$basearch\n",
			wantRefresh: "zypper --non-interactive refresh alpacax-alpamon",
		},
		{
			name:        "mirror uses the same scoped refresh",
			repoExport:  deadSection + "\n[alpamon-mirror]\nenabled=1\nbaseurl=https://packages.alpacax.com/yum/stable/x86_64\n",
			wantRefresh: "zypper --non-interactive refresh alpamon-mirror",
		},
		{
			name:        "mirror on a continued baseurl line",
			repoExport:  "[m]\nenabled=1\nbaseurl=https://other.example/x\n        https://packages.alpacax.com/yum/stable/x86_64\n",
			wantRefresh: "zypper --non-interactive refresh m",
		},
		{
			name:        "mirror in metadata is ignored",
			repoExport:  deadSection + "name=https://packages.alpacax.com/yum/stable/\ngpgkey=https://packages.alpacax.com/yum/stable/\n",
			wantRefresh: "zypper --non-interactive refresh",
		},
		{
			name:        "mirror on a continued metadata line is ignored",
			repoExport:  deadSection + "gpgkey=https://other.example/key\n        https://packages.alpacax.com/yum/stable/\n",
			wantRefresh: "zypper --non-interactive refresh",
		},
		{
			name:        "mirrorlist field supplies the mirror URL",
			repoExport:  "[alpamon-mirror]\nenabled=1\nmirrorlist=https://packages.alpacax.com/yum/stable/x86_64\n",
			wantRefresh: "zypper --non-interactive refresh alpamon-mirror",
		},
		{
			name:        "metalink field supplies the mirror URL",
			repoExport:  "[alpamon-mirror]\nenabled=1\nmetalink=https://packages.alpacax.com/yum/stable/x86_64\n",
			wantRefresh: "zypper --non-interactive refresh alpamon-mirror",
		},
		{
			name:        "APT mirror path is ignored",
			repoExport:  "[apt-path]\nenabled=1\nbaseurl=https://packages.alpacax.com/apt/stable/\n",
			wantRefresh: "zypper --non-interactive refresh",
		},
		{
			name:        "no alpamon repo falls back to an unscoped refresh",
			repoExport:  deadSection,
			wantRefresh: "zypper --non-interactive refresh",
		},
		{
			// A disabled repo serves nothing, so scoping to it would turn a
			// working upgrade into a failing one.
			name:        "disabled alpamon repo falls back",
			repoExport:  "[alpamon]\nenabled=0\nbaseurl=https://packagecloud.io/alpacax/alpamon/rpm_any/rpm_any/$basearch\n",
			wantRefresh: "zypper --non-interactive refresh",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockExec := common.NewMockCommandExecutor(t)
			mockWS := &MockWSClient{}
			ctxManager := agent.NewContextManager()
			workerPool := pool.NewPool(2, 10)
			defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
			defer ctxManager.Shutdown()

			mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
			handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
			setPackageManagerAndID(t, utils.PkgZypper, "opensuse-leap")
			mockExec.SetResult("zypper --non-interactive lr --export -", 0, tt.repoExport, nil)

			_, _, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
			require.NoError(t, err)

			var refreshed, updated bool
			for _, c := range mockExec.GetExecutedCommands() {
				switch c.Name + " " + strings.Join(c.Args, " ") {
				case tt.wantRefresh:
					refreshed = true
				// `update -r <alias>` would load only that repo and fail to
				// resolve dependencies from the distribution repos.
				case "zypper --non-interactive update alpamon":
					updated = true
				}
			}
			assert.True(t, refreshed, "expected %q, got %+v", tt.wantRefresh, mockExec.GetExecutedCommands())
			assert.True(t, updated, "expected an unscoped update, got %+v", mockExec.GetExecutedCommands())
		})
	}
}

// TestSystemHandler_Upgrade_ZypperRefreshesEveryEnabledChannel checks that every enabled channel repo is refreshed
// in one command, whatever the running build's channel.
func TestSystemHandler_Upgrade_ZypperRefreshesEveryEnabledChannel(t *testing.T) {
	section := func(alias, repo, enabled string) string {
		return "[" + alias + "]\nenabled=" + enabled + "\nbaseurl=https://packagecloud.io/alpacax/" + repo + "/rpm_any/rpm_any/$basearch\n\n"
	}

	tests := []struct {
		name       string
		repoExport string
		wantAlias  string
	}{
		{"dev-only host", section("alpamon-dev", "alpamon-dev", "1"), "alpamon-dev"},
		{"rc-only host", section("alpamon-latest", "alpamon-latest", "1"), "alpamon-latest"},
		{"all three in listing order", section("dev", "alpamon-dev", "1") + section("stable", "alpamon", "1") + section("rc", "alpamon-latest", "1"), "dev stable rc"},
		{"disabled channel is skipped", section("alpamon-dev", "alpamon-dev", "0") + section("alpamon", "alpamon", "1"), "alpamon"},
		{"unrelated repo sharing the prefix is skipped", section("kube", "alpamon-kube", "1") + section("alpamon", "alpamon", "1"), "alpamon"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockExec := common.NewMockCommandExecutor(t)
			mockWS := &MockWSClient{}
			ctxManager := agent.NewContextManager()
			workerPool := pool.NewPool(2, 10)
			defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
			defer ctxManager.Shutdown()

			mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
			handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
			setPackageManagerAndID(t, utils.PkgZypper, "opensuse-leap")
			mockExec.SetResult("zypper --non-interactive lr --export -", 0, tt.repoExport, nil)

			_, _, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
			require.NoError(t, err)

			const refresh = "zypper --non-interactive refresh"
			var refreshes []string
			for _, c := range mockExec.GetExecutedCommands() {
				if line := c.Name + " " + strings.Join(c.Args, " "); strings.HasPrefix(line, refresh) {
					refreshes = append(refreshes, line)
				}
			}
			assert.Equal(t, []string{refresh + " " + tt.wantAlias}, refreshes)
		})
	}
}

// The refresh exists to keep a stale-metadata no-op from reporting success, so
// its failure must stop the upgrade instead of falling through to the update.
func TestSystemHandler_Upgrade_ZypperRefreshFailureStopsTheUpgrade(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
	setPackageManagerAndID(t, utils.PkgZypper, "opensuse-leap")
	mockExec.SetResult("zypper --non-interactive refresh", 4, "repo error", errors.New("exit status 4"))

	exitCode, _, _ := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	assert.Equal(t, 4, exitCode, "the refresh exit code must survive")
	for _, c := range mockExec.GetExecutedCommands() {
		assert.NotContains(t, strings.Join(c.Args, " "), "update", "the update must not run after a failed refresh")
	}
}

func writeAptAlpamonSource(t *testing.T) (dir, alpamonFile string) {
	t.Helper()
	dir = t.TempDir()
	alpamonFile = filepath.Join(dir, "alpacax_alpamon.list")
	require.NoError(t, os.WriteFile(alpamonFile, []byte("deb https://packagecloud.io/alpacax/alpamon/ubuntu/ jammy main\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "other.list"), []byte("deb http://dead.invalid.example/repo jammy main\n"), 0o644))
	setAptSourcesDir(t, dir)
	return dir, alpamonFile
}

// TestResolveAptAlpamonSources_IgnoresCommentedOutSource checks that a commented-out
// line does not count as alpamon's source, since apt ignores it too.
func TestResolveAptAlpamonSources_IgnoresCommentedOutSource(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "alpacax_alpamon.list"),
		[]byte("# deb https://packagecloud.io/alpacax/alpamon/ubuntu/ jammy main\n"), 0o644))
	setAptSourcesDir(t, dir)

	assert.Empty(t, resolveAptAlpamonSources())
}

// TestResolveAptAlpamonSources_MatchesDeb822SourcesFile checks that a deb822 .sources
// file, which uses "URIs:" instead of a "deb" line, still resolves.
func TestResolveAptAlpamonSources_MatchesDeb822SourcesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "alpacax_alpamon.sources")
	require.NoError(t, os.WriteFile(path,
		[]byte("Types: deb\nURIs: https://packagecloud.io/alpacax/alpamon/ubuntu/\nSuites: jammy\nComponents: main\n"), 0o644))
	setAptSourcesDir(t, dir)

	assert.Equal(t, []string{path}, resolveAptAlpamonSources())
}

// TestResolveAptAlpamonSources_DisabledDeb822StanzaIsIgnored checks that a
// deb822 stanza disabled via "Enabled: no" is not treated as apt's source,
// since apt itself skips it.
func TestResolveAptAlpamonSources_DisabledDeb822StanzaIsIgnored(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "alpacax_alpamon.sources"),
		[]byte("Types: deb\nURIs: https://packagecloud.io/alpacax/alpamon/ubuntu/\nSuites: jammy\nComponents: main\nEnabled: no\n"), 0o644))
	setAptSourcesDir(t, dir)

	assert.Empty(t, resolveAptAlpamonSources())
}

func TestResolveAptAlpamonSources_FoldedDeb822EnabledValue(t *testing.T) {
	const mirror = "https://packages.alpacax.com/apt/stable/"
	const packagecloud = "https://packagecloud.io/alpacax/alpamon/ubuntu/"
	tests := []struct {
		name  string
		uri   string
		value string
		want  bool
	}{
		{"disabled mirror", mirror, "no", false},
		{"disabled Packagecloud", packagecloud, "no", false},
		{"enabled mirror", mirror, "yes", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "alpamon.sources")
			content := "Types: deb\nURIs: " + tt.uri + "\nSuites: any\nComponents: main\nEnabled:\n " + tt.value + "\n"
			require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
			setAptSourcesDir(t, dir)

			if tt.want {
				assert.Equal(t, []string{path}, resolveAptAlpamonSources())
			} else {
				assert.Empty(t, resolveAptAlpamonSources())
			}
		})
	}
}

func TestResolveAptAlpamonSources_EnabledStanzaAfterDisabledOneInSameFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "alpacax_alpamon.sources")
	content := "Types: deb\nURIs: https://packagecloud.io/alpacax/alpamon/ubuntu/\nSuites: jammy\nComponents: main\nEnabled: no\n" +
		"\n" +
		"Types: deb\nURIs: https://packagecloud.io/alpacax/alpamon/ubuntu/\nSuites: focal\nComponents: main\n"
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	setAptSourcesDir(t, dir)

	assert.Equal(t, []string{path}, resolveAptAlpamonSources())
}

// TestResolveAptAlpamonSources_Deb822EnabledFieldIsCaseInsensitive checks that
// "enabled: No" is still recognized as apt's false spelling for the field.
func TestResolveAptAlpamonSources_Deb822EnabledFieldIsCaseInsensitive(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "alpacax_alpamon.sources"),
		[]byte("Types: deb\nURIs: https://packagecloud.io/alpacax/alpamon/ubuntu/\nSuites: jammy\nComponents: main\nenabled: No\n"), 0o644))
	setAptSourcesDir(t, dir)

	assert.Empty(t, resolveAptAlpamonSources())
}

func TestResolveAptAlpamonSources_DisabledAlpamonStanzaDoesNotLeakEnabledState(t *testing.T) {
	dir := t.TempDir()
	content := "Types: deb\nURIs: https://packagecloud.io/alpacax/alpamon/ubuntu/\nSuites: jammy\nComponents: main\nEnabled: no\n" +
		"\n" +
		"Types: deb\nURIs: http://dead.invalid.example/repo\nSuites: jammy\nComponents: main\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "alpacax_alpamon.sources"), []byte(content), 0o644))
	setAptSourcesDir(t, dir)

	assert.Empty(t, resolveAptAlpamonSources())
}

func TestResolveAptAlpamonSources_FallsBackToListFileWhenSourcesFileIsDisabled(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "alpacax_alpamon.sources"),
		[]byte("Types: deb\nURIs: https://packagecloud.io/alpacax/alpamon/ubuntu/\nSuites: jammy\nComponents: main\nEnabled: no\n"), 0o644))
	listPath := filepath.Join(dir, "alpacax_alpamon.list")
	require.NoError(t, os.WriteFile(listPath,
		[]byte("deb https://packagecloud.io/alpacax/alpamon/ubuntu/ jammy main\n"), 0o644))
	setAptSourcesDir(t, dir)

	assert.Equal(t, []string{listPath}, resolveAptAlpamonSources())
}

// TestResolveAptAlpamonSources_ReturnsEveryEnabledChannelSource checks that every enabled channel source resolves
// in both formats, in os.ReadDir order, and nothing else does.
func TestResolveAptAlpamonSources_ReturnsEveryEnabledChannelSource(t *testing.T) {
	listLine := func(repo string) string {
		return "deb https://packagecloud.io/alpacax/" + repo + "/ubuntu/ jammy main\n"
	}
	stanza := func(repo string) string {
		return "Types: deb\nURIs: https://packagecloud.io/alpacax/" + repo + "/ubuntu/\nSuites: jammy\nComponents: main\n"
	}
	disabledStanza := func(repo string) string { return stanza(repo) + "Enabled: no\n" }

	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"dev-only list", map[string]string{"alpacax_alpamon-dev.list": listLine("alpamon-dev")}, []string{"alpacax_alpamon-dev.list"}},
		{"rc-only sources", map[string]string{"alpacax_alpamon-latest.sources": stanza("alpamon-latest")}, []string{"alpacax_alpamon-latest.sources"}},
		{"all three channels", map[string]string{
			"alpacax_alpamon.list":        listLine("alpamon"),
			"alpacax_alpamon-dev.list":    listLine("alpamon-dev"),
			"alpacax_alpamon-latest.list": listLine("alpamon-latest"),
		}, []string{"alpacax_alpamon-dev.list", "alpacax_alpamon-latest.list", "alpacax_alpamon.list"}},
		{"disabled channel stanza is skipped", map[string]string{
			"alpacax_alpamon-dev.sources": disabledStanza("alpamon-dev"),
			"alpacax_alpamon.sources":     stanza("alpamon"),
		}, []string{"alpacax_alpamon.sources"}},
		{"unrelated repo sharing the prefix is skipped", map[string]string{
			"alpacax_alpamon-kube.list": listLine("alpamon-kube"),
			"alpacax_alpamon.list":      listLine("alpamon"),
		}, []string{"alpacax_alpamon.list"}},
		{"channel named only in an inline comment is skipped", map[string]string{
			"mirror.list":          "deb https://mirror.example.com/ubuntu/ jammy main # was packagecloud.io/alpacax/alpamon-dev/\n",
			"alpacax_alpamon.list": listLine("alpamon"),
		}, []string{"alpacax_alpamon.list"}},
		{"mirror sources are scoped in both formats", map[string]string{
			"stable.list":    "deb https://packages.alpacax.com/apt/stable any main\n",
			"latest.sources": "Types: deb\nURIs: https://packages.alpacax.com/apt/latest/\nSuites: any\nComponents: main\n",
			"kubectl.list":   "deb https://packages.alpacax.com/kubectl/ any main\n",
			"rpm.list":       "deb https://packages.alpacax.com/yum/stable/ any main\n",
			"rpm.sources":    "Types: deb\nURIs: https://packages.alpacax.com/yum/stable/\nSuites: any\nComponents: main\n",
		}, []string{"latest.sources", "stable.list"}},
		{"mirror URIs can share or continue a field", map[string]string{
			"continued.sources": "Types: deb\nURIs: https://other.example/x\n https://packages.alpacax.com/apt/latest\nSuites: any\nComponents: main\n",
			"multiple.sources":  "Types: deb\nURIs:https://other.example/x https://packages.alpacax.com/apt/dev\nSuites: any\nComponents: main\n",
		}, []string{"continued.sources", "multiple.sources"}},
		{"mirror URLs in metadata are ignored", map[string]string{
			"comma.list":                   "deb https://other.example/x,https://packages.alpacax.com/apt/stable/ any main\n",
			"options.list":                 "deb [arch=amd64 signed-by=https://packages.alpacax.com/apt/stable/ lang=//packages.alpacax.com/apt/stable/] https://other.example/x any main\n",
			"signed.sources":               "Types: deb\nURIs: https://other.example/x\nSuites: any\nComponents: main\nSigned-By: https://packages.alpacax.com/apt/stable/\n",
			"signed-continuation.sources":  "Types: deb\nURIs: https://other.example/x\nSigned-By:\n https://packages.alpacax.com/apt/stable/\nSuites: any\nComponents: main\n",
			"valid-double.list":            `deb [signed-by=/usr/share/keyrings/alpamon.gpg] "https://packages.alpacax.com/apt/latest/" any main` + "\n",
			"single-quoted-tolerated.list": "deb [arch=amd64 signed-by=/usr/share/keyrings/alpamon.gpg] 'https://packages.alpacax.com/apt/stable' any main\n",
		}, []string{"single-quoted-tolerated.list", "valid-double.list"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tt.files {
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644))
			}
			setAptSourcesDir(t, dir)
			want := make([]string, 0, len(tt.want))
			for _, name := range tt.want {
				want = append(want, filepath.Join(dir, name))
			}

			assert.Equal(t, want, resolveAptAlpamonSources())
		})
	}
}

// TestSystemHandler_Upgrade_AptRefreshesEveryChannelBeforeInstall checks that a host running an rc build that also
// carries stable refreshes both before the install; otherwise a release promoted to stable hides behind a stale list.
func TestSystemHandler_Upgrade_AptRefreshesEveryChannelBeforeInstall(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	setVersion(t, "2.6.0-rc1")
	mockVersions := &MockVersionResolver{LatestVersion: "v2.6.0", PamVersion: ""}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
	setPackageManagerAndID(t, utils.PkgApt, "")
	dir := t.TempDir()
	for _, repo := range []string{"alpamon", "alpamon-latest"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "alpacax_"+repo+".list"),
			[]byte("deb https://packagecloud.io/alpacax/"+repo+"/ubuntu/ jammy main\n"), 0o644))
	}
	setAptSourcesDir(t, dir)

	exitCode, _, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)

	var steps []string
	for _, c := range mockExec.GetExecutedCommands() {
		if c.Name != "apt-get" {
			continue
		}
		joined := strings.Join(c.Args, " ")
		if src, ok := strings.CutPrefix(joined, "update -y -o Acquire::Retries=3 -o Dir::Etc::sourcelist="); ok {
			steps = append(steps, "update "+filepath.Base(strings.Fields(src)[0]))
		} else {
			steps = append(steps, strings.Fields(joined)[0])
		}
	}
	assert.Equal(t, []string{"update alpacax_alpamon-latest.list", "update alpacax_alpamon.list", "install"}, steps)
}

// TestSystemHandler_Upgrade_ScopesAptUpdateToAlpamonSource checks that a broken
// third-party source cannot fail the upgrade, as the zypper path already ensures.
func TestSystemHandler_Upgrade_ScopesAptUpdateToAlpamonSource(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
	setPackageManagerAndID(t, utils.PkgApt, "")
	_, alpamonFile := writeAptAlpamonSource(t)

	exitCode, _, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)

	scopedUpdateAt, installAt := -1, -1
	for i, c := range mockExec.GetExecutedCommands() {
		joined := c.Name + " " + strings.Join(c.Args, " ")
		if c.Name == "apt-get" && strings.Contains(joined, "update") {
			assert.Contains(t, joined, "Dir::Etc::sourcelist="+alpamonFile, "the update must scope to the alpamon source file")
			assert.Contains(t, joined, "Dir::Etc::sourceparts=-", "the update must not also read sources.list.d")
			assert.Contains(t, joined, "APT::Get::List-Cleanup=0", "cleanup must be disabled so unrelated lists are left alone")
			scopedUpdateAt = i
		}
		assert.NotContains(t, joined, "apt-get update -y -o Acquire::Retries=3 &&", "an unscoped apt-get update must not run")
		if strings.Contains(joined, "apt-get install --only-upgrade") && strings.Contains(joined, "alpamon") {
			installAt = i
		}
	}
	assert.GreaterOrEqual(t, scopedUpdateAt, 0, "a scoped apt-get update must run, got %+v", mockExec.GetExecutedCommands())
	assert.GreaterOrEqual(t, installAt, 0, "an install must run, got %+v", mockExec.GetExecutedCommands())
	assert.Less(t, scopedUpdateAt, installAt, "the install must run after the scoped update")
}

// TestSystemHandler_Upgrade_AptUpdateFailureStopsTheUpgradeAndNamesTheStep checks that
// a failed update skips install and names its step: a bare "exit 100" does not.
func TestSystemHandler_Upgrade_AptUpdateFailureStopsTheUpgradeAndNamesTheStep(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
	setPackageManagerAndID(t, utils.PkgApt, "")
	_, alpamonFile := writeAptAlpamonSource(t)

	const updateOutput = "E: The repository '...' does not have a Release file."
	mockExec.SetResult("apt-get update -y -o Acquire::Retries=3 -o Dir::Etc::sourcelist="+alpamonFile+" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0",
		100, updateOutput, errors.New("exit status 100"))

	exitCode, output, _ := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})

	assert.Equal(t, 100, exitCode, "the update's exit code must survive")
	assert.Contains(t, output, "apt-get update", "the failure must name the step that failed")
	assert.Contains(t, output, "100", "the failure must name the exit code")
	for _, c := range mockExec.GetExecutedCommands() {
		joined := c.Name + " " + strings.Join(c.Args, " ")
		assert.NotContains(t, joined, "apt-get install", "install must not run after a failed update")
	}
}

func TestSystemHandler_Upgrade_AptInstallFailureNamesTheStep(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
	setPackageManagerAndID(t, utils.PkgApt, "")
	writeAptAlpamonSource(t)

	const installOutput = "E: Sub-process /usr/bin/dpkg returned an error code (1)"
	mockExec.SetResult("apt-get install --only-upgrade alpamon -y -o Acquire::Retries=3 -o "+utils.AptLockTimeout,
		100, installOutput, errors.New("exit status 100"))

	exitCode, output, _ := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})

	assert.Equal(t, 100, exitCode, "the install's exit code must survive")
	assert.Contains(t, output, installOutput, "the original dpkg failure must remain in the output")
	assert.Contains(t, output, "apt-get install exited 100", "the failure must name the step and exit code")
	assert.NotContains(t, output, "apt-get update exited", "a successful update must not be reported as a failure")
}

// A repo skipped elsewhere on the host cannot hide a missed alpamon update once
// alpamon's own repo has been refreshed on its own, so 106 is success there and
// a failure when there was nothing to scope to.
func TestSystemHandler_Upgrade_ZypperSkippedRepoDependsOnScope(t *testing.T) {
	tests := []struct {
		name       string
		repoExport string
		want       int
	}{
		{
			name:       "scoped refresh tolerates a skipped repo",
			repoExport: "[alpamon]\nenabled=1\nbaseurl=https://packagecloud.io/alpacax/alpamon/rpm_any/rpm_any/$basearch\n",
			want:       0,
		},
		{
			name:       "unscoped refresh does not",
			repoExport: "[repo-oss]\nenabled=1\nbaseurl=http://download.opensuse.org/distribution/leap/$releasever/repo/oss/\n",
			want:       106,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockExec := common.NewMockCommandExecutor(t)
			mockWS := &MockWSClient{}
			ctxManager := agent.NewContextManager()
			workerPool := pool.NewPool(2, 10)
			defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
			defer ctxManager.Shutdown()

			mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
			handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
			setPackageManagerAndID(t, utils.PkgZypper, "opensuse-leap")
			mockExec.SetResult("zypper --non-interactive lr --export -", 0, tt.repoExport, nil)
			mockExec.SetResult("zypper --non-interactive update alpamon", 106, "", errors.New("exit status 106"))

			exitCode, _, _ := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
			assert.Equal(t, tt.want, exitCode)
		})
	}
}

// A kernel or zypper self-update ends the command with an informational code,
// which must not reach the console as a failure.
func TestSystemHandler_SystemUpdate_ZypperInformationalExitCodes(t *testing.T) {
	tests := []struct {
		name       string
		pkgManager string
		platformID string
		cmd        string
		exitCode   int
		want       int
	}{
		{"reboot needed", utils.PkgZypper, "opensuse-leap", "zypper --non-interactive refresh && zypper --non-interactive update", 102, 0},
		{"package manager restart needed", utils.PkgZypper, "opensuse-leap", "zypper --non-interactive refresh && zypper --non-interactive update", 103, 0},
		// Informational does not mean successful; see docs/opensuse.md.
		{"patch-check code stays a failure", utils.PkgZypper, "opensuse-leap", "zypper --non-interactive refresh && zypper --non-interactive update", 100, 100},
		{"capability not found stays a failure", utils.PkgZypper, "opensuse-leap", "zypper --non-interactive refresh && zypper --non-interactive update", 104, 104},
		{"skipped repo stays a failure", utils.PkgZypper, "opensuse-leap", "zypper --non-interactive refresh && zypper --non-interactive update", 106, 106},
		{"failed post script stays a failure", utils.PkgZypper, "opensuse-leap", "zypper --non-interactive refresh && zypper --non-interactive update", 107, 107},
		{"unreachable repo stays a failure", utils.PkgZypper, "opensuse-leap", "zypper --non-interactive refresh && zypper --non-interactive update", 4, 4},
		// apt has no informational family, so 102 there is a real failure.
		{"apt is untouched", utils.PkgApt, "ubuntu", "apt-get update -o Acquire::Retries=3 && apt-get upgrade -y -o Acquire::Retries=3 -o " + utils.AptLockTimeout +
			" && apt-get autoremove -y -o " + utils.AptLockTimeout, 102, 102},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockExec := common.NewMockCommandExecutor(t)
			mockWS := &MockWSClient{}
			ctxManager := agent.NewContextManager()
			workerPool := pool.NewPool(2, 10)
			defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
			defer ctxManager.Shutdown()

			handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, &MockVersionResolver{}, nil)
			setPackageManagerAndID(t, tt.pkgManager, tt.platformID)
			mockExec.SetResult("sh -c "+tt.cmd, tt.exitCode, "", errors.New("exit status"))

			exitCode, _, err := handler.Execute(context.Background(), common.Update.String(), &common.CommandArgs{})
			assert.Equal(t, tt.want, exitCode, "zypper exit %d", tt.exitCode)
			if tt.want == 0 {
				assert.NoError(t, err, "a normalized exit must drop the error")
			} else {
				assert.Error(t, err, "a real failure must keep its error")
			}
		})
	}
}

// The agent's own upgrade shares the normalization, where the exit code also
// gates the pam version cache invalidation.
func TestSystemHandler_Upgrade_ZypperRebootNeededIsSuccess(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: "v1.0.0"}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
	setPackageManagerAndID(t, utils.PkgZypper, "opensuse-leap")

	mockExec.SetResult(
		"zypper --non-interactive update alpamon alpamon-pam",
		102, "", errors.New("exit status 102"),
	)

	exitCode, _, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	assert.Equal(t, 0, exitCode, "reboot-needed must normalize to success")
	assert.NoError(t, err, "a normalized exit must drop the error")
	assert.True(t, mockVersions.InvalidatePamCalled, "the pam cache must be invalidated when the upgrade succeeded")
}

// Leap/SLES must NOT use dup: it would jump to the next service pack.
func TestSystemHandler_SystemUpdate_ZypperDupOnlyOnTumbleweed(t *testing.T) {
	tests := []struct {
		name       string
		platformID string
		wantCmd    string
		rejectCmd  string
	}{
		{"tumbleweed", "opensuse-tumbleweed", "zypper --non-interactive dup", "zypper --non-interactive update"},
		{"leap", "opensuse-leap", "zypper --non-interactive update", "zypper --non-interactive dup"},
		{"sles", "sles", "zypper --non-interactive update", "zypper --non-interactive dup"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockExec := common.NewMockCommandExecutor(t)
			mockWS := &MockWSClient{}
			ctxManager := agent.NewContextManager()
			workerPool := pool.NewPool(2, 10)
			defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
			defer ctxManager.Shutdown()

			handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, &MockVersionResolver{}, nil)
			setPackageManagerAndID(t, utils.PkgZypper, tt.platformID)

			_, _, err := handler.Execute(context.Background(), common.Update.String(), &common.CommandArgs{})
			require.NoError(t, err)

			var found bool
			for _, c := range mockExec.GetExecutedCommands() {
				joined := strings.Join(c.Args, " ")
				require.NotContains(t, joined, tt.rejectCmd, "%s must not run it", tt.name)
				if strings.Contains(joined, tt.wantCmd) {
					found = true
				}
			}
			assert.True(t, found, "expected %q, got %+v", tt.wantCmd, mockExec.GetExecutedCommands())
		})
	}
}

// The purge runs detached, so a held dpkg lock would fail it with nobody watching.
func TestSystemHandler_Uninstall_AptWaitsForDpkgLock(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()
	handler := NewSystemHandler(mockExec, &MockWSClient{}, ctxManager, workerPool, newMockVersionResolver(), nil)
	setPackageManagerAndID(t, utils.PkgApt, "")

	handler.executeUninstall(nil)

	var purge string
	for _, c := range mockExec.GetExecutedCommands() {
		if joined := strings.Join(c.Args, " "); strings.Contains(joined, "apt-get purge alpamon") {
			purge = joined
		}
	}
	require.NotEmpty(t, purge, "expected an apt-get purge, got %+v", mockExec.GetExecutedCommands())
	assert.Contains(t, purge, "apt-get purge alpamon -y -o DPkg::Lock::Timeout=")
	assert.Contains(t, purge, "apt-get autoremove -y -o DPkg::Lock::Timeout=")
}

// Asserts against every captured command: the uninstall is scheduled through
// systemd-run where systemd exists and a deferred subshell where it does not, so
// the zypper string lands in different argv positions per host.
func TestSystemHandler_Uninstall_UsesZypper(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
	setPackageManagerAndID(t, utils.PkgZypper, "opensuse-leap")

	handler.executeUninstall(nil)

	var found bool
	for _, c := range mockExec.GetExecutedCommands() {
		joined := strings.Join(c.Args, " ")
		if strings.Contains(joined, "zypper --non-interactive remove alpamon") {
			found = true
		}
		assert.NotContains(t, joined, "yum remove", "a zypper host must not run yum")
		assert.NotContains(t, joined, "apt-get purge", "a zypper host must not run apt")
	}
	assert.True(t, found, "expected a zypper remove command, got %+v", mockExec.GetExecutedCommands())
}

func TestSystemHandler_Uninstall_UnregistersOnlyUnderItsOwnConnection(t *testing.T) {
	setPackageManagerAndID(t, utils.PkgBrew, "")
	for _, ended := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			lease := &agentlease.Lease{}
			lease.Protect()
			api, ws := &MockAPISession{}, &MockWSClient{}
			handler := NewSystemHandler(common.NewMockCommandExecutor(t), ws, nil, nil, newMockVersionResolver(), api)
			handler.uninstallDone = make(chan struct{})
			grant := lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
			code, _, err := handler.Execute(agentlease.WithGrant(t.Context(), grant), common.ByeBye.String(), nil)
			require.NoError(t, err)
			require.Zero(t, code)
			if ended {
				lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
			}
			<-handler.uninstallDone
			assert.Equal(t, ended, len(api.DeleteCalls) == 0)
			assert.True(t, ws.ShutDownCalled, "the uninstall itself goes on")
		})
	}
}

// Without systemd the deferred removal must leave the command's process group: run as an ordinary
// command, a backgrounded `sleep 5 && remove` is killed with the group when the shell exits.
func TestSystemHandler_Uninstall_WithoutSystemdStartsDetached(t *testing.T) {
	orig := hasSystemd
	hasSystemd = func() bool { return false }
	t.Cleanup(func() { hasSystemd = orig })

	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
	setPackageManagerAndID(t, utils.PkgApt, "ubuntu")

	handler.executeUninstall(nil)

	commands := mockExec.GetExecutedCommands()
	require.Len(t, commands, 1, "want only the detached removal, got %+v", commands)
	c := commands[0]
	assert.True(t, c.Detached, "the deferred removal must be started detached")
	assert.Equal(t, "/bin/sh", c.Name)
	require.Len(t, c.Args, 2)
	assert.Equal(t, "-c", c.Args[0])
	assert.True(t, strings.HasPrefix(c.Args[1], "(sleep 5 && apt-get purge alpamon -y -o "+utils.AptLockTimeout+" && apt-get autoremove -y -o "+utils.AptLockTimeout+") >>"), "script: %q", c.Args[1])
	assert.False(t, strings.HasSuffix(strings.TrimSpace(c.Args[1]), "&"), "the script must not background itself: %q", c.Args[1])
	assert.True(t, mockWS.ShutDownCalled, "the agent must shut itself down once the uninstall is scheduled")
}

func TestRetryWhileZypperLocked(t *testing.T) {
	orig := zypperLockRetryDelay
	zypperLockRetryDelay = 0
	t.Cleanup(func() { zypperLockRetryDelay = orig })

	tests := []struct {
		name       string
		pkgManager string
		lockedRuns int
		wantCalls  int
		wantExit   int
	}{
		{"retries until the lock clears", utils.PkgZypper, 1, 2, 0},
		{"gives up after the attempt cap", utils.PkgZypper, 99, zypperLockAttempts, 7},
		// apt has no ZYPP_LOCKED, so 7 there is a real failure to report as-is.
		{"apt exit 7 is not retried", utils.PkgApt, 99, 1, 7},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setPackageManagerAndID(t, tt.pkgManager, "opensuse-leap")

			var calls int
			exitCode, _, _ := retryWhileZypperLocked(context.Background(), func() (int, string, error) {
				calls++
				if calls <= tt.lockedRuns {
					return 7, "locked", errors.New("exit status 7")
				}
				return 0, "", nil
			})

			assert.Equal(t, tt.wantCalls, calls)
			assert.Equal(t, tt.wantExit, exitCode)
		})
	}
}

// A console update racing the agent's own upgrade, or packagekit holding the
// lock, must not surface as a failed command when the lock clears.
func TestSystemHandler_ZypperLockIsRetried(t *testing.T) {
	orig := zypperLockRetryDelay
	zypperLockRetryDelay = 0
	t.Cleanup(func() { zypperLockRetryDelay = orig })

	tests := []struct {
		name    string
		command string
	}{
		{"system update", common.Update.String()},
		{"agent upgrade", common.Upgrade.String()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockExec := &lockedThenFreeExecutor{MockCommandExecutor: common.NewMockCommandExecutor(t), lockedRuns: 1}
			mockWS := &MockWSClient{}
			ctxManager := agent.NewContextManager()
			workerPool := pool.NewPool(2, 10)
			defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
			defer ctxManager.Shutdown()

			mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
			handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
			setPackageManagerAndID(t, utils.PkgZypper, "opensuse-leap")

			exitCode, _, _ := handler.Execute(context.Background(), tt.command, &common.CommandArgs{})
			assert.Equal(t, 0, exitCode, "the retry must recover")
			assert.GreaterOrEqual(t, mockExec.calls, 2, "the lock must be retried")
		})
	}
}

// zypper exits 0 with "No update candidate" when vendor stickiness blocks the
// upgrade, so the exit code alone cannot say whether the package moved.
func TestSystemHandler_Upgrade_ZypperNoOpIsReported(t *testing.T) {
	tests := []struct {
		name         string
		afterVersion string
		wantNote     bool
	}{
		{"version moved", "2.4.1-1", false},
		{"version unchanged", "2.4.0-1", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockExec := &versionSteppingExecutor{
				MockCommandExecutor: common.NewMockCommandExecutor(t),
				before:              "2.4.0-1",
				after:               tt.afterVersion,
			}
			mockWS := &MockWSClient{}
			ctxManager := agent.NewContextManager()
			workerPool := pool.NewPool(2, 10)
			defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
			defer ctxManager.Shutdown()

			mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
			handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
			setPackageManagerAndID(t, utils.PkgZypper, "opensuse-leap")

			exitCode, output, _ := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
			// A repo that has not published the build yet is routine, so the
			// command stays successful either way.
			require.Equal(t, 0, exitCode, "output: %q", output)
			assert.Equal(t, tt.wantNote, strings.Contains(output, "did not move"), "output: %q", output)
			if tt.wantNote {
				assert.Contains(t, output, "2.4.0-1", "the note must name the version still installed")
			}
		})
	}
}

// An apt host must not pay for the rpm query, and must keep reporting the
// package manager's own exit code.
func TestSystemHandler_Upgrade_NoVersionProbeOnApt(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
	setPackageManagerAndID(t, utils.PkgApt, "ubuntu")

	exitCode, _, _ := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	assert.Equal(t, 0, exitCode)
	assert.False(t, mockExec.Invoked("rpm"), "an apt host must not run rpm")
}

// SLES 12, which the SUSE prefixes accept, ships systemd 228 and so rejects
// --collect. Retrying without it keeps the removal scheduled instead of falling
// back to a synchronous one that tears the agent down mid-command.
func TestSystemHandler_Uninstall_RetriesWithoutCollect(t *testing.T) {
	orig := hasSystemd
	hasSystemd = func() bool { return true }
	t.Cleanup(func() { hasSystemd = orig })

	tests := []struct {
		name            string
		plainScheduleOK bool
		wantSyncRemoval bool
	}{
		{"retry schedules the removal", true, false},
		{"both attempts fail, removal runs synchronously", false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockExec := common.NewMockCommandExecutor(t)
			mockWS := &MockWSClient{}
			ctxManager := agent.NewContextManager()
			workerPool := pool.NewPool(2, 10)
			defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
			defer ctxManager.Shutdown()

			handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, newMockVersionResolver(), nil)
			handler.uninstallDelay = time.Millisecond
			handler.uninstallDone = make(chan struct{})
			setPackageManagerAndID(t, utils.PkgZypper, "sles")

			schedule := "--uid=0 --gid=0 --unit=alpamon-uninstall --on-active=5 --timer-property=AccuracySec=1s --description=Alpamon Uninstall Service /bin/sh -c zypper --non-interactive remove alpamon; systemctl reset-failed alpamon-uninstall.service 2>/dev/null || true; systemctl reset-failed alpamon-uninstall.timer 2>/dev/null || true"
			mockExec.SetResult("systemd-run --collect "+schedule, 1, "unrecognized option '--collect'", errors.New("exit status 1"))
			if !tt.plainScheduleOK {
				mockExec.SetResult("systemd-run "+schedule, 1, "failed", errors.New("exit status 1"))
			}

			_, _, err := handler.Execute(context.Background(), common.ByeBye.String(), &common.CommandArgs{})
			require.NoError(t, err)
			<-handler.uninstallDone

			var retried, syncRemoval bool
			for _, c := range mockExec.GetExecutedCommands() {
				joined := c.Name + " " + strings.Join(c.Args, " ")
				switch {
				case joined == "systemd-run "+schedule:
					retried = true
				case c.Name == "sh" && strings.Contains(joined, "zypper --non-interactive remove alpamon") &&
					!strings.Contains(joined, "systemd-run"):
					syncRemoval = true
				}
			}
			assert.True(t, retried, "expected a retry without --collect, got %+v", mockExec.GetExecutedCommands())
			assert.Equal(t, tt.wantSyncRemoval, syncRemoval, "synchronous removal")
		})
	}
}

// zypper's own output does not name the missing subscription or repository that
// produced these codes, and the console shows the operator nothing else.
func TestWithZypperHint(t *testing.T) {
	tests := []struct {
		name       string
		pkgManager string
		exitCode   int
		wantHint   string
	}{
		{"unreachable repo", utils.PkgZypper, 4, "zypper lr --uri"},
		{"no repositories", utils.PkgZypper, 6, "SUSEConnect --status"},
		{"package in no repository", utils.PkgZypper, 104, "zypper addrepo"},
		{"lock never cleared", utils.PkgZypper, 7, "zypper ps"},
		{"skipped repo that was not tolerated", utils.PkgZypper, 106, "zypper refresh"},
		{"success is left alone", utils.PkgZypper, 0, ""},
		{"other failures are left alone", utils.PkgZypper, 8, ""},
		{"yum is left alone", utils.PkgYum, 6, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setPackageManagerAndID(t, tt.pkgManager, "opensuse-leap")

			got := withZypperHint(tt.exitCode, "zypper said something")
			if tt.wantHint == "" {
				assert.Equal(t, "zypper said something", got, "the output must be left untouched")
				return
			}
			assert.Contains(t, got, tt.wantHint, "the hint must be present")
			assert.True(t, strings.HasPrefix(got, "zypper said something"),
				"the hint must follow zypper's own output, got %q", got)
		})
	}
}

// The refresh runs before the update and returns on its own, so its failures need
// the hint too.
func TestSystemHandler_Upgrade_ZypperRefreshFailureCarriesTheHint(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)
	setPackageManagerAndID(t, utils.PkgZypper, "sles")
	mockExec.SetResult("zypper --non-interactive refresh", 6, "No repositories defined.", errors.New("exit status 6"))

	exitCode, output, _ := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	require.Equal(t, 6, exitCode)
	assert.Contains(t, output, "SUSEConnect --status")
}

func setVersion(t *testing.T, v string) {
	t.Helper()
	original := version.Version
	version.Version = v
	t.Cleanup(func() { version.Version = original })
}

// GoReleaser strips the leading "v" that the release pointer keeps.
func TestSystemHandler_Upgrade_TagPrefixIsNotAnUpgrade(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	setVersion(t, "2.5.0")

	mockVersions := &MockVersionResolver{
		LatestVersion: "v2.5.0",
		PamVersion:    "",
	}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)

	var selfUpdateCalled bool
	handler.selfUpdateFn = func(_ context.Context, _ string, _ updater.Options) error {
		selfUpdateCalled = true
		return nil
	}

	originalPlatformLike := utils.PlatformLike
	utils.SetPlatformLike("darwin")
	t.Cleanup(func() { utils.SetPlatformLike(originalPlatformLike) })
	setPackageManagerAndID(t, utils.PkgBrew, "")

	exitCode, output, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})

	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)
	assert.Contains(t, output, "up-to-date")
	assert.False(t, selfUpdateCalled, "an already-current agent must not reinstall itself")
	assert.False(t, mockWS.RestartCalled, "an already-current agent must not restart")
}

func TestSystemHandler_Upgrade_IgnoresStaleReleasePointer(t *testing.T) {
	for _, tc := range []struct {
		packageManager string
		running        string
	}{
		{utils.PkgBrew, "2.10.0"},
		{utils.PkgNone, "2.10.0-rc.1"},
	} {
		t.Run(tc.packageManager, func(t *testing.T) {
			mockExec := common.NewMockCommandExecutor(t)
			mockWS := &MockWSClient{}
			ctxManager := agent.NewContextManager()
			workerPool := pool.NewPool(2, 10)
			t.Cleanup(ctxManager.Shutdown)
			t.Cleanup(func() { require.NoError(t, workerPool.Shutdown(time.Second)) })
			setVersion(t, tc.running)
			setPackageManagerAndID(t, tc.packageManager, "")
			handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool,
				&MockVersionResolver{LatestVersion: "v2.9.99"}, nil)
			var selfUpdateCalled bool
			handler.selfUpdateFn = func(context.Context, string, updater.Options) error {
				selfUpdateCalled = true
				return errors.New("unexpected self-update")
			}

			exitCode, output, err := handler.Execute(t.Context(), common.Upgrade.String(), &common.CommandArgs{})
			require.NoError(t, err)
			assert.Zero(t, exitCode)
			assert.Contains(t, output, "older release (v2.9.99)")
			assert.Empty(t, mockExec.GetExecutedCommands())
			assert.False(t, selfUpdateCalled)
			assert.False(t, mockWS.RestartCalled)
		})
	}
}

func TestSystemHandler_Upgrade_StaleReleasePointerUsesPackageManager(t *testing.T) {
	for _, tc := range []struct {
		packageManager string
		command        string
		action         string
	}{
		{utils.PkgApt, "apt-get", "install"},
		{utils.PkgYum, "yum", "update"},
		{utils.PkgZypper, "zypper", "update"},
	} {
		t.Run(tc.packageManager, func(t *testing.T) {
			mockExec := common.NewMockCommandExecutor(t)
			ctxManager := agent.NewContextManager()
			workerPool := pool.NewPool(2, 10)
			t.Cleanup(ctxManager.Shutdown)
			t.Cleanup(func() { require.NoError(t, workerPool.Shutdown(time.Second)) })
			setVersion(t, "2.10.0")
			setPackageManagerAndID(t, tc.packageManager, "")
			handler := NewSystemHandler(mockExec, &MockWSClient{}, ctxManager, workerPool,
				&MockVersionResolver{LatestVersion: "v2.9.99"}, nil)

			exitCode, _, err := handler.Execute(t.Context(), common.Upgrade.String(), &common.CommandArgs{})
			require.NoError(t, err)
			assert.Zero(t, exitCode)
			install := findLastExecuted(mockExec, tc.command)
			require.NotNil(t, install, "a stale pointer must still reach the package manager")
			assert.Contains(t, install.Args, tc.action)
			assert.Contains(t, install.Args, "alpamon")
		})
	}
}

func TestOlderStableRelease(t *testing.T) {
	tests := []struct {
		name    string
		tag     string
		running string
		stale   bool
	}{
		{"newer minor", "v2.11.0", "2.10.0", false},
		{"newer patch", "v2.10.1", "2.10.0", false},
		{"newer major", "v3.0.0", "2.99.99", false},
		{"same release", "v2.10.0", "2.10.0", false},
		{"older minor", "v2.9.99", "2.10.0", true},
		{"older than prerelease", "v2.11.0", "2.12.0-rc.1", true},
		{"stable after prerelease", "v2.12.0", "2.12.0-rc.1", false},
		{"older than build with metadata", "v2.11.0", "v2.12.0+build.1", true},
		{"leading zero in tag", "v02.10.0", "2.11.0", false},
		{"malformed tag", "v2.10", "2.11.0", false},
		{"development build", "v2.10.0", "dev", false},
		{"empty running version", "v2.10.0", "", false},
		{"incomplete running version", "v2.10.0", "2.11", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.stale, olderStableRelease(tt.tag, tt.running))
		})
	}
}

// TestSystemHandler_Upgrade_PamIsNotComparedToAlpamonRelease pins that the
// installed alpamon-pam version is never compared against alpamon's own release
// tag: the two are independent version streams. alpamon-pam is handed to the
// package manager whenever it is installed, and alpamon joins the transaction
// only when it is genuinely behind.
func TestSystemHandler_Upgrade_PamIsNotComparedToAlpamonRelease(t *testing.T) {
	mockExec := common.NewMockCommandExecutor(t)
	mockWS := &MockWSClient{}
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	defer func() { _ = workerPool.Shutdown(1 * time.Second) }()
	defer ctxManager.Shutdown()

	setVersion(t, "2.5.0")

	mockVersions := &MockVersionResolver{LatestVersion: "v2.5.0", PamVersion: "1.1.5"}
	handler := NewSystemHandler(mockExec, mockWS, ctxManager, workerPool, mockVersions, nil)

	originalPlatformLike := utils.PlatformLike
	utils.SetPlatformLike("debian")
	t.Cleanup(func() { utils.SetPlatformLike(originalPlatformLike) })
	setPackageManagerAndID(t, utils.PkgApt, "")

	exitCode, _, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)

	install := findExecutedAptInstall(mockExec)
	require.NotNil(t, install, "an installed alpamon-pam must reach the package manager")
	assert.Equal(t, []string{"install", "--only-upgrade", "alpamon-pam", "-y", "-o", "Acquire::Retries=3", "-o", utils.AptLockTimeout}, install.Args,
		"only alpamon-pam is behind; alpamon itself is already current")
	assert.True(t, mockVersions.InvalidatePamCalled, "the cached pam version must be refreshed after the upgrade")
}

func setYumReposDirs(t *testing.T, dirs ...string) {
	t.Helper()
	orig := updater.YumReposDirs
	updater.YumReposDirs = dirs
	t.Cleanup(func() { updater.YumReposDirs = orig })
}

func writeYumRepos(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644))
	}
	setYumReposDirs(t, dir)
}

func runYumUpgrade(t *testing.T) *common.MockCommandExecutor {
	t.Helper()
	mockExec := common.NewMockCommandExecutor(t)
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	t.Cleanup(func() { _ = workerPool.Shutdown(1 * time.Second) })
	t.Cleanup(ctxManager.Shutdown)
	mockVersions := &MockVersionResolver{LatestVersion: "v9.9.9", PamVersion: ""}
	handler := NewSystemHandler(mockExec, &MockWSClient{}, ctxManager, workerPool, mockVersions, nil)
	setPackageManagerAndID(t, utils.PkgYum, "rocky")

	exitCode, _, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})
	require.NoError(t, err)
	require.Equal(t, 0, exitCode)
	return mockExec
}

func TestSystemHandler_Upgrade_YumSkipsUnavailableReposOtherThanAlpamons(t *testing.T) {
	writeYumRepos(t, map[string]string{
		"alpacax_alpamon.repo": yumAlpamonRepoFile,
		"docker-ce.repo":       yumThirdPartyRepoFile,
		"rocky.repo":           "[baseos]\nname=BaseOS\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?repo=BaseOS-$releasever\n",
		"notes.txt":            "[not-a-repo]\nenabled=1\n",
	})

	mockExec := runYumUpgrade(t)

	yum := findLastExecuted(mockExec, "yum")
	require.NotNil(t, yum, "the upgrade must run yum as its own argv, got %+v", mockExec.GetExecutedCommands())
	assert.Equal(t, []string{
		"--setopt=*.skip_if_unavailable=True",
		"--setopt=alpacax_alpamon.skip_if_unavailable=False",
		"--setopt=alpacax_alpamon-source.skip_if_unavailable=False",
		"update", "-y", "alpamon",
	}, yum.Args)
	assert.Nil(t, findLastExecuted(mockExec, "sh"), "the yum upgrade must not go through a shell")
}

// TestSystemHandler_Upgrade_YumKeepsEveryChannelRepoStrict checks that an rc or dev host's own repo stays strict;
// a skip on it would turn that channel's outage into "Nothing to do." and a successful exit.
func TestSystemHandler_Upgrade_YumKeepsEveryChannelRepoStrict(t *testing.T) {
	writeYumRepos(t, map[string]string{
		"alpacax_alpamon-latest.repo": "[alpacax_alpamon-latest]\nbaseurl=https://packagecloud.io/alpacax/alpamon-latest/el/9/$basearch\n",
		"alpacax_alpamon-dev.repo":    "[alpacax_alpamon-dev]\nbaseurl=https://packagecloud.io/alpacax/alpamon-dev/el/9/$basearch\n",
		"docker-ce.repo":              yumThirdPartyRepoFile,
	})

	mockExec := runYumUpgrade(t)

	yum := findLastExecuted(mockExec, "yum")
	require.NotNil(t, yum, "the upgrade must run yum as its own argv, got %+v", mockExec.GetExecutedCommands())
	assert.Equal(t, []string{
		"--setopt=*.skip_if_unavailable=True",
		"--setopt=alpacax_alpamon-dev.skip_if_unavailable=False",
		"--setopt=alpacax_alpamon-latest.skip_if_unavailable=False",
		"update", "-y", "alpamon",
	}, yum.Args)
}

func TestSystemHandler_Upgrade_YumAddsNoSetoptsWithoutAnAlpamonRepo(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"no alpamon repo":       {"docker-ce.repo": yumThirdPartyRepoFile},
		"alpamon repo disabled": {"alpacax_alpamon.repo": strings.ReplaceAll(yumAlpamonRepoFile, "enabled=1", "enabled=0"), "docker-ce.repo": yumThirdPartyRepoFile},
		"alpamon url commented": {"alpacax_alpamon.repo": "[alpacax_alpamon]\n#baseurl=https://packagecloud.io/alpacax/alpamon/el/9/$basearch\n", "docker-ce.repo": yumThirdPartyRepoFile},
	} {
		t.Run(name, func(t *testing.T) {
			writeYumRepos(t, files)

			mockExec := runYumUpgrade(t)

			yum := findLastExecuted(mockExec, "yum")
			require.NotNil(t, yum, "the upgrade must still run yum when no alpamon repo resolves, got %+v", mockExec.GetExecutedCommands())
			assert.Equal(t, []string{"update", "-y", "alpamon"}, yum.Args,
				"a skip on every repo would hide an outage of alpamon's own, so none may be set without it")
		})
	}
}

func TestSystemHandler_Upgrade_YumDisablesARepoWhoseMirrorlistFails(t *testing.T) {
	writeYumRepos(t, map[string]string{
		"alpacax_alpamon.repo": yumAlpamonRepoFile,
		"CentOS-Base.repo":     "[base]\nmirrorlist=http://mirrorlist.centos.org/?release=$releasever&repo=os\n",
	})
	mockExec := common.NewMockCommandExecutor(t)
	strict := "--setopt=*.skip_if_unavailable=True --setopt=alpacax_alpamon.skip_if_unavailable=False --setopt=alpacax_alpamon-source.skip_if_unavailable=False"
	mockExec.SetResult("yum "+strict+" update -y alpamon", 1, "Cannot find a valid baseurl for repo: base/7/x86_64\n", nil)
	ctxManager := agent.NewContextManager()
	workerPool := pool.NewPool(2, 10)
	t.Cleanup(func() { _ = workerPool.Shutdown(1 * time.Second) })
	t.Cleanup(ctxManager.Shutdown)
	handler := NewSystemHandler(mockExec, &MockWSClient{}, ctxManager, workerPool, &MockVersionResolver{LatestVersion: "v9.9.9"}, nil)
	setPackageManagerAndID(t, utils.PkgYum, "centos")

	exitCode, output, err := handler.Execute(context.Background(), common.Upgrade.String(), &common.CommandArgs{})

	require.NoError(t, err)
	assert.Equal(t, 0, exitCode)
	yum := findLastExecuted(mockExec, "yum")
	require.NotNil(t, yum, "the upgrade must run yum, got %+v", mockExec.GetExecutedCommands())
	assert.Equal(t, append(strings.Fields(strict), "--disablerepo=base", "update", "-y", "alpamon"), yum.Args)
	assert.Contains(t, output, "Disabled yum repos whose mirrorlist could not be reached: base.")
}

func TestSystemHandler_Upgrade_YumAddsNoSetoptsWhenTheReposDirIsMissing(t *testing.T) {
	setYumReposDirs(t, filepath.Join(t.TempDir(), "missing"))

	mockExec := runYumUpgrade(t)

	yum := findLastExecuted(mockExec, "yum")
	require.NotNil(t, yum, "an unreadable repos dir must not stop the upgrade, got %+v", mockExec.GetExecutedCommands())
	assert.Equal(t, []string{"update", "-y", "alpamon"}, yum.Args)
}
