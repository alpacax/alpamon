package runner

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/internal/safego"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/process"
	"golang.org/x/mod/semver"
)

// CodeServerConfig holds all code-server configuration in one place.
type CodeServerConfig struct {
	// Timeouts
	InstallTimeout time.Duration
	StartupTimeout time.Duration
	IdleTimeout    time.Duration

	// Paths
	UserDataDirName string

	// Daemon settings (config.yaml)
	Auth               string
	DisableTelemetry   bool
	DisableUpdateCheck bool

	// Editor settings (settings.json)
	ColorTheme                string
	WindowTitle               string
	TelemetryLevel            string
	StartupEditor             string
	RestoreWindows            string
	UpdateMode                string
	DisableWorkspaceTrust     bool
	DisableWelcomeWalkthrough bool

	// Extension gallery
	ExtensionGalleryServiceURL string
	ExtensionGalleryItemURL    string
}

// Minimum free memory required to start code-server.
const minFreeMemoryForEditor uint64 = 512 * 1024 * 1024 // 512MB

// Minimum free disk space required to install code-server.
const (
	editorArchiveSpace uint64 = 225 << 20
	editorReleaseSpace uint64 = 675 << 20
)

const (
	codeServerReadyPollInterval = time.Second
	codeServerReadyDialTimeout  = time.Second
	codeServerStopGrace         = 10 * time.Second
	editorDownloadStallTimeout  = 15 * time.Second // a stalled download must not hold up the fallback
	editorRunCheckTimeout       = 10 * time.Second
	editorInstallPause          = 10 * time.Minute // after a failed install, while an earlier release works
)

// Layout of the user-data-dir that the platform-specific setupUserDataFiles
// writes; ToArgs points code-server at the config file.
const (
	userDataConfigFile   = "config.yaml"
	userDataUserDir      = "User"
	userDataSettingsFile = "settings.json"
)

// defaultConfig is the singleton configuration instance.
var defaultConfig = &CodeServerConfig{
	// Timeouts
	InstallTimeout: 5 * time.Minute,
	StartupTimeout: 30 * time.Second,
	IdleTimeout:    1 * time.Hour,

	// Paths
	UserDataDirName: ".alpamon-editor",

	// Daemon settings
	Auth:               "none",
	DisableTelemetry:   true,
	DisableUpdateCheck: true,

	// Editor settings
	ColorTheme:                "Default Dark Modern",
	WindowTitle:               "${dirty}${activeEditorShort}${separator}${rootName}${separator}Alpamon Editor",
	TelemetryLevel:            "off",
	StartupEditor:             "none",
	RestoreWindows:            "none",
	UpdateMode:                "none",
	DisableWorkspaceTrust:     true,
	DisableWelcomeWalkthrough: true,

	// Extension gallery (OpenVSX)
	ExtensionGalleryServiceURL: "https://open-vsx.org/vscode/gallery",
	ExtensionGalleryItemURL:    "https://open-vsx.org/vscode/item",
}

var configOnce sync.Once

// GetCodeServerConfig returns the code-server configuration.
// On the first call, it applies the editor idle timeout from alpamon.conf.
func GetCodeServerConfig() *CodeServerConfig {
	configOnce.Do(func() {
		defaultConfig.IdleTimeout = time.Duration(config.GlobalSettings.EditorIdleTimeout) * time.Minute
	})
	return defaultConfig
}

// checkEditorResources verifies sufficient memory is available for code-server.
// Uses fail-open policy: if metrics cannot be retrieved, startup is allowed.
func checkEditorResources() error {
	memInfo, err := mem.VirtualMemory()
	if err != nil {
		return nil
	}
	if memInfo.Available < minFreeMemoryForEditor {
		return fmt.Errorf("insufficient memory: %dMB available, %dMB required",
			memInfo.Available/1024/1024, minFreeMemoryForEditor/1024/1024)
	}
	return nil
}

// ToConfigYAML generates config.yaml content for code-server daemon.
func (c *CodeServerConfig) ToConfigYAML() string {
	return fmt.Sprintf("auth: %s\ndisable-telemetry: %t\ndisable-update-check: %t\n",
		c.Auth, c.DisableTelemetry, c.DisableUpdateCheck)
}

// codeServerSettings is the settings.json body for the code-server editor.
// Fields follow CodeServerConfig's editor-settings order; the emitted key
// order is JSON-irrelevant and locked by TestToSettingsJSONGolden.
type codeServerSettings struct {
	ColorTheme            string `json:"workbench.colorTheme"`
	WindowTitle           string `json:"window.title"`
	TelemetryLevel        string `json:"telemetry.telemetryLevel"`
	StartupEditor         string `json:"workbench.startupEditor"`
	RestoreWindows        string `json:"window.restoreWindows"`
	UpdateMode            string `json:"update.mode"`
	WorkspaceTrustEnabled bool   `json:"security.workspace.trust.enabled"`
	OpenWalkthrough       bool   `json:"workbench.welcomePage.walkthroughs.openOnInstall"`
}

// ToSettingsJSON generates settings.json content for VS Code editor.
func (c *CodeServerConfig) ToSettingsJSON() ([]byte, error) {
	settings := codeServerSettings{
		ColorTheme:            c.ColorTheme,
		WindowTitle:           c.WindowTitle,
		TelemetryLevel:        c.TelemetryLevel,
		StartupEditor:         c.StartupEditor,
		RestoreWindows:        c.RestoreWindows,
		UpdateMode:            c.UpdateMode,
		WorkspaceTrustEnabled: !c.DisableWorkspaceTrust,
		OpenWalkthrough:       !c.DisableWelcomeWalkthrough,
	}
	return json.MarshalIndent(settings, "", "  ")
}

// ToExtensionGalleryEnv generates the EXTENSIONS_GALLERY environment variable value.
func (c *CodeServerConfig) ToExtensionGalleryEnv() string {
	return fmt.Sprintf(`{"serviceUrl": "%s", "itemUrl": "%s"}`,
		c.ExtensionGalleryServiceURL, c.ExtensionGalleryItemURL)
}

// ToArgs generates command line arguments for code-server.
func (c *CodeServerConfig) ToArgs(socketPath string, userDataDir string) []string {
	return []string{
		"--config", filepath.Join(userDataDir, userDataConfigFile),
		"--user-data-dir", userDataDir,
		"--socket", socketPath,
		"--socket-mode", "600",
		"--idle-timeout-seconds", fmt.Sprintf("%d", int(c.IdleTimeout.Seconds())),
	}
}

// ToEnv generates environment variables for code-server process.
func (c *CodeServerConfig) ToEnv(homeDir string, includeXDG bool, username string) []string {
	env := utils.MinimalChildEnvironment(homeDir, username)
	if runtime.GOOS == "darwin" {
		for i, entry := range env {
			if strings.HasPrefix(entry, "PATH=") {
				env[i] += ":/opt/homebrew/bin:/opt/homebrew/sbin"
			}
		}
	}
	env = append(env, "EXTENSIONS_GALLERY="+c.ToExtensionGalleryEnv())
	for _, entry := range os.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		switch key {
		case "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy":
			if !strings.Contains(value, "://") {
				value = "http://" + value
			}
			proxy, err := url.Parse(value)
			if err != nil || proxy.Host == "" || proxy.Opaque != "" || proxy.RawQuery != "" || proxy.Fragment != "" || (proxy.Path != "" && proxy.Path != "/") {
				continue
			}
			env = append(env, key+"="+(&url.URL{Scheme: proxy.Scheme, Host: proxy.Host}).String())
		default:
			if editorPassthroughEnv(key) {
				env = append(env, entry)
			}
		}
	}

	if includeXDG {
		env = append(env,
			fmt.Sprintf("XDG_DATA_HOME=%s", filepath.Join(homeDir, ".local", "share")),
			fmt.Sprintf("XDG_CONFIG_HOME=%s", filepath.Join(homeDir, ".config")),
		)
	}

	return env
}

// rootCodeServerPrefix is where a root agent installs code-server, in a root-owned tree
// outside /usr/local, whose subdirs Homebrew hands to an admin account on Intel Macs.
const rootCodeServerPrefix = "/opt/alpamon/code-server"

// Common installation paths for code-server
var codeServerPaths = []string{
	"/usr/bin/code-server",
	"/usr/local/bin/code-server",
	"/opt/homebrew/bin/code-server", // macOS Homebrew
}

// CodeServerStatus represents the current state of code-server.
type CodeServerStatus string

const (
	CodeServerStatusIdle       CodeServerStatus = "idle"
	CodeServerStatusInstalling CodeServerStatus = "installing"
	CodeServerStatusStarting   CodeServerStatus = "starting"
	CodeServerStatusReady      CodeServerStatus = "ready"
	CodeServerStatusError      CodeServerStatus = "error"
	CodeServerStatusStopped    CodeServerStatus = "stopped" // final: Start runs once, and Stop cancels its context
)

// CodeServerManager manages a code-server process for editor tunneling.
type CodeServerManager struct {
	socketRemoved   bool
	socketRoot      *os.Root
	socketCleanupMu sync.Mutex
	peerWarnOnce    sync.Once
	proc            *codeServerProcess
	socketPath      string
	username        string
	groupname       string
	homeDir         string
	procAttr        *syscall.SysProcAttr // nil keeps Alpamon's own credentials
	ctx             context.Context
	cancel          context.CancelFunc
	mu              sync.RWMutex
	status          CodeServerStatus
	lastError       string
	startOnce       sync.Once
	startErr        error

	stopGrace        time.Duration
	terminateFn      func(*os.Process) error        // signals the process group while its leader remains unreaped
	prepareSocketDir func(*CodeServerManager) error // prepares an agent-owned base and editor-owned session directory
	dialReady        func() (net.Conn, error)       // probes readiness; nil dials the socket
}

// NewCodeServerManager runs the editor as the requested user for root agents.
// A non-root agent can start an editor only for its own account.
func NewCodeServerManager(parentCtx context.Context, username, groupname string) (*CodeServerManager, error) {
	id, err := lookupUserForCodeServer(username, groupname)
	if err != nil {
		return nil, err
	}

	if id.username != "" {
		username = id.username
	}
	ctx, cancel := context.WithCancel(parentCtx)

	return &CodeServerManager{
		username:   username,
		socketPath: filepath.Join(editorSocketBase(runtime.GOOS, os.Geteuid(), utils.RunDir()), rand.Text(), "cs.sock"),
		groupname:  id.groupname,
		homeDir:    id.homeDir,
		procAttr:   id.procAttr,
		ctx:        ctx,
		cancel:     cancel,
		status:     CodeServerStatusIdle,

		stopGrace:   codeServerStopGrace,
		terminateFn: terminateProcess,
	}, nil
}

// Status returns the current status and last error message.
func (m *CodeServerManager) Status() (CodeServerStatus, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status, m.lastError
}

// StartAsync starts code-server installation/startup in background.
// Returns immediately. Use Status() to check progress.
func (m *CodeServerManager) StartAsync() {
	m.mu.Lock()
	if m.status != CodeServerStatusIdle {
		m.mu.Unlock()
		return
	}

	// Set initial status based on installation state
	if isCodeServerInstalled() || editorInstallPaused() {
		m.status = CodeServerStatusStarting
	} else {
		m.status = CodeServerStatusInstalling
	}
	m.mu.Unlock()

	safego.Go("code-server async start", func() {
		if err := m.Start(); err != nil {
			m.mu.Lock()
			if m.setStatusLocked(CodeServerStatusError) {
				m.lastError = err.Error()
			}
			m.mu.Unlock()
			log.Error().Err(err).Msg("code-server startup failed.")
		}
	}, nil)
}

// Start installs (if needed) and starts code-server on its private socket.
// Lock is held only for short field updates to avoid blocking Status()/Stop() during
// long-running install/startup operations.
func (m *CodeServerManager) Start() error {
	m.startOnce.Do(func() {
		defer safego.Recover("code-server start", func() {
			m.startErr = errCodeServerPanicked // the Once is spent; without this, later Start calls report success
			_ = m.stopProcess()
			m.removeSocketDir() // stopProcess removes it only after a reap, and launch may have panicked before one
		})
		m.startErr = m.doStart()
	})
	return m.startErr
}

// doStart performs the actual code-server installation and startup.
func (m *CodeServerManager) doStart() error {
	if err := checkEditorResources(); err != nil {
		return err
	}

	started, err := m.startFirstWorking()
	if err != nil {
		_ = m.stopProcess() // not Stop: the status has to carry this error
		return err
	}
	version := "of unknown version" // the host's own
	if started.release != "" {
		version = filepath.Base(started.release)
	}
	log.Info().Msgf("code-server %s started for user %s from %s (Alpamon pins v%s).", version, m.username, started.path, editorReleaseVersion)

	// Not from a home directory, which may be shared with a host whose processes this one cannot see.
	if prefix, isRoot, err := editorInstallLocation(); err == nil && isRoot && started.release == pinnedEditorRelease(prefix) {
		if err := removeStaleEditorReleases(prefix); err != nil {
			log.Warn().Err(err).Msg("Could not clean up old code-server releases.")
		}
	}
	return nil
}

// editorStarts is read-locked while an editor picks and starts a code-server, so cleanup cannot take it away.
var editorStarts sync.RWMutex

// startFirstWorking starts the best code-server this host can run and returns once it is ready.
func (m *CodeServerManager) startFirstWorking() (codeServer, error) {
	editorStarts.RLock()
	defer editorStarts.RUnlock()

	prefix, isRoot, err := editorInstallLocation()
	if err != nil {
		return codeServer{}, err
	}

	// Setup user data directory with settings (no lock needed)
	userDataDir, err := setupUserDataDir(m.ctx, m.homeDir, m.username, m.groupname)
	if err != nil {
		return codeServer{}, fmt.Errorf("failed to setup user data dir: %w", err)
	}

	var firstErr error
	ran := make(map[string]bool) // by file, since another path to one that ran only repeats the failure
	for cs, err := range m.codeServers(prefix, isRoot) {
		retry := true // after an install that failed there may be another one
		if err == nil {
			file, linkErr := filepath.EvalSymlinks(cs.path)
			if linkErr != nil {
				file = cs.path
			}
			if ran[file] {
				continue
			}
			if ran[file], retry, err = m.run(cs, userDataDir); err == nil {
				return cs, nil
			}
			log.Warn().Err(err).Str("path", cs.path).Msg("code-server did not start.")
		}
		if firstErr == nil {
			firstErr = err
		}
		if !retry {
			break
		}
	}
	if firstErr == nil {
		firstErr = errors.New("code-server not found")
	}
	return codeServer{}, firstErr
}

// codeServers yields the code-servers to try, best first, and installs the pinned release when it is needed.
// It yields the error of a failed install in place of that release.
func (m *CodeServerManager) codeServers(prefix string, isRoot bool) iter.Seq2[codeServer, error] {
	return func(yield func(codeServer, error) bool) {
		pinned := pinnedCodeServer(prefix)
		triedEarlier := false
		if checkInstalledRelease(pinned.release, isRoot) == nil {
			if !yield(pinned, nil) {
				return
			}
		} else if needsPinnedRelease(prefix, isRoot) {
			var install *editorInstall
			if !editorInstallPaused() {
				install, triedEarlier = joinEditorInstall(m.ctx, prefix, isRoot)
			}
			if install == nil || triedEarlier { // an earlier release can start without waiting for an install
				triedEarlier = true
				for cs := range earlierCodeServers(prefix, isRoot) {
					if !yield(cs, nil) {
						if install != nil {
							install.leave()
						}
						return
					}
				}
			}
			if install == nil {
				install, _ = joinEditorInstall(m.ctx, prefix, isRoot)
			}
			err := m.waitForInstall(install)
			if err != nil {
				log.Warn().Err(err).Msg("Pinned code-server release is unavailable.")
				pinned = codeServer{}
			}
			if !yield(pinned, err) || m.ctx.Err() != nil {
				return
			}
		}
		if !triedEarlier {
			for cs := range earlierCodeServers(prefix, isRoot) {
				if !yield(cs, nil) {
					return
				}
			}
		}
		// Looked up last, so a directory on PATH that does not answer cannot hold up a better one.
		check := isRoot && len(managedEditorReleases(prefix, isRoot)) > 0
		for path := range hostCodeServers(runtime.GOOS, isRoot) {
			if check {
				resolved, err := resolveFallbackPath(m, path)
				if err != nil {
					log.Warn().Err(err).Str("path", path).Msg("Skipped a code-server on this host.")
					continue
				}
				path = resolved
			}
			if !yield(codeServer{path: path}, nil) {
				return
			}
		}
	}
}

func (m *CodeServerManager) waitForInstall(install *editorInstall) error {
	m.setStatus(CodeServerStatusInstalling)
	return install.wait(m.ctx)
}

// run starts cs and returns once the status is ready. ran reports that its process started, and retry that
// nothing of it is left running, so another one can be started in its place.
func (m *CodeServerManager) run(cs codeServer, userDataDir string) (ran, retry bool, err error) {
	if !m.setStatus(CodeServerStatusStarting) {
		return false, false, errCodeServerStopped
	}
	if cs.release != "" {
		if err := checkEditorRuns(m.ctx, cs.release); err != nil {
			return false, m.ctx.Err() == nil, err
		}
	}
	proc, err := m.launch(cs.path, userDataDir)
	if err != nil {
		return false, !errors.Is(err, errCodeServerStopped), err
	}
	watched := make(chan struct{})
	safego.Go("code-server exit watcher", func() {
		defer close(watched)
		<-proc.done
		m.mu.Lock()
		if m.status == CodeServerStatusReady {
			m.status = CodeServerStatusError
			m.lastError = "code-server exited"
		}
		m.mu.Unlock()
		m.removeSocketDir()
	}, nil)

	// Wait for code-server to be ready (no lock needed)
	err = m.waitForReady(proc.done)
	if err == nil {
		err = m.markReady(proc.done)
	}
	if err == nil {
		return true, false, nil
	}
	if errors.Is(err, errCodeServerStopped) {
		return true, false, err // Stop took the process with it
	}
	err = fmt.Errorf("code-server failed to start: %w", err)

	// m.proc stays, so a Stop from here on waits for this process too.
	_ = proc.end(m.terminateFn, m.stopGrace) // an error means it had to be killed, which the wait below covers
	timer := time.NewTimer(m.stopGrace)
	defer timer.Stop()
	select {
	case <-watched: // the session directory is gone, so the next attempt can create it again
		return true, m.ctx.Err() == nil, err
	case <-m.ctx.Done():
	case <-timer.C:
	}
	return true, false, err
}

// markReady publishes the ready status unless Stop got there first or the process is already gone.
func (m *CodeServerManager) markReady(done <-chan struct{}) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status == CodeServerStatusStopped {
		return errCodeServerStopped
	}
	select {
	case <-done:
		return errCodeServerExited
	default:
	}
	m.status = CodeServerStatusReady
	return nil
}

var (
	errCodeServerStopped  = errors.New("code-server was stopped while starting")
	errCodeServerPanicked = errors.New("code-server startup panicked")
	errCodeServerExited   = errors.New("code-server process exited unexpectedly")
)

// launch prepares the socket directory and starts code-server under m.mu, so
// Stop cannot slip in between; the deferred unlock keeps a panic from leaving m.mu held.
func (m *CodeServerManager) launch(codeServerPath, userDataDir string) (*codeServerProcess, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status == CodeServerStatusStopped || m.ctx.Err() != nil {
		return nil, errCodeServerStopped
	}
	m.socketCleanupMu.Lock()
	m.socketRemoved = false // an earlier attempt removed its own
	m.socketCleanupMu.Unlock()
	prepare := m.prepareSocketDir
	if prepare == nil {
		prepare = prepareEditorSocketDir
	}
	if err := prepare(m); err != nil {
		return nil, fmt.Errorf("failed to prepare editor socket: %w", err)
	}
	cmd, err := startCodeServerProcess(m.ctx, m, codeServerPath, userDataDir)
	if err != nil {
		m.removeSocketDir()
		return nil, err
	}
	m.proc = startReaper(cmd, waitExit)
	return m.proc, nil
}

func (m *CodeServerManager) setStatus(status CodeServerStatus) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.setStatusLocked(status)
}

// setStatusLocked moves m to status unless Stop got there first, so a start racing
// Stop cannot report a code-server that is gone. The caller holds m.mu.
func (m *CodeServerManager) setStatusLocked(status CodeServerStatus) bool {
	if m.status == CodeServerStatusStopped {
		return false
	}
	m.status = status
	return true
}

// codeServerProcess is a started code-server whose leader stays unreaped until its
// group has been killed.
type codeServerProcess struct {
	cmd       *exec.Cmd
	mu        sync.Mutex // held from a signal's check to its send, and over the kill and the reap
	done      chan struct{}
	unwatched bool // the exit could not be watched, so the reap runs unlocked
}

// startReaper owns the only cmd.Wait: a second one would race it over cmd.ProcessState.
// cmd must lead its own process group.
func startReaper(cmd *exec.Cmd, watchExit func(pid int) error) *codeServerProcess {
	p := &codeServerProcess{cmd: cmd, done: make(chan struct{})}
	// A reaper that panics falls back to the unswept wait, so done still closes once the leader exits.
	safego.Go("code-server reaper", func() { p.reap(watchExit) }, p.waitUnwatched)
	return p
}

func (p *codeServerProcess) reap(watchExit func(pid int) error) {
	if err := watchExit(p.cmd.Process.Pid); err != nil {
		// The leader may still be running, so the reap cannot hold p.mu against Stop.
		log.Debug().Err(err).Msg("Could not watch code-server exit, so its group is not swept.")
		p.waitUnwatched()
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// Nothing else signals what the leader left behind.
	if err := killProcess(p.cmd.Process); err != nil && !errors.Is(err, syscall.ESRCH) {
		log.Debug().Err(err).Msg("Failed to kill what code-server left in its process group.")
	}
	p.wait()
}

// waitUnwatched reaps the leader without holding p.mu, so Stop can still kill it.
func (p *codeServerProcess) waitUnwatched() {
	p.mu.Lock()
	p.unwatched = true
	p.mu.Unlock()
	p.wait()
}

func (p *codeServerProcess) wait() {
	if err := p.cmd.Wait(); err != nil {
		log.Debug().Err(err).Msg("code-server process exited.")
	}
	close(p.done)
}

// signal calls fn on the leader unless it is reaped, which reports os.ErrProcessDone.
func (p *codeServerProcess) signal(fn func(*os.Process) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.done:
		return os.ErrProcessDone
	default:
	}
	if p.unwatched {
		return p.cmd.Process.Kill() // the handle refuses once reaped, which a group signal cannot
	}
	return fn(p.cmd.Process)
}

// Stop terminates code-server and waits for the reap, even before it is
// ready—the doStart failure path. It takes m.mu itself, so a caller holding it
// deadlocks; the wait runs unlocked so Status() still answers.
func (m *CodeServerManager) Stop() error {
	m.mu.Lock()
	m.status = CodeServerStatusStopped
	m.mu.Unlock()
	return m.stopProcess()
}

// stopProcess is Stop without the final status, for doStart's failure path.
func (m *CodeServerManager) stopProcess() error {
	m.mu.Lock()
	proc := m.proc
	grace, terminate := m.stopGrace, m.terminateFn
	m.proc = nil
	m.mu.Unlock()

	if m.cancel != nil {
		defer m.cancel()
	}

	if proc == nil {
		return nil
	}
	defer func() {
		select {
		case <-proc.done:
			m.removeSocketDir()
		default:
		}
	}()
	return proc.end(terminate, grace)
}

// end terminates the process group and waits for the reap, up to grace before it kills the group.
func (p *codeServerProcess) end(terminate func(*os.Process) error, grace time.Duration) error {
	// A reaped leader was the reaper's to sweep, so its pgid is nothing to signal.
	// A failed signal still leaves a child to collect, so the wait below runs anyway.
	switch err := p.signal(terminate); {
	case errors.Is(err, os.ErrProcessDone):
		return nil
	case err != nil:
		log.Warn().Err(err).Msg("Failed to signal code-server, waiting for it anyway.")
	}
	log.Info().Msg("Stopping code-server...")

	timer := time.NewTimer(grace)
	defer timer.Stop()

	select {
	case <-p.done:
	case <-timer.C:
		// Not terminate: it would repeat the SIGTERM just ignored.
		if killErr := p.signal(killProcess); !errors.Is(killErr, os.ErrProcessDone) {
			log.Warn().Err(killErr).Dur("grace", grace).Msg("code-server did not exit in time, sending SIGKILL.")
			return fmt.Errorf("code-server did not exit within %v", grace)
		}
	}

	log.Info().Msg("code-server stopped.")
	return nil
}

// waitForReady waits for code-server to listen on its socket. It watches the reaper
// channel, not m.cmd, which a concurrent Stop may have already cleared.
func (m *CodeServerManager) waitForReady(waitDone <-chan struct{}) error {
	cfg := GetCodeServerConfig()
	deadline := time.NewTimer(cfg.StartupTimeout)
	defer deadline.Stop()

	ticker := time.NewTicker(codeServerReadyPollInterval)
	defer ticker.Stop()

	dial := m.dialSocket
	if m.dialReady != nil {
		dial = m.dialReady
	}
	for {
		// A completed process cannot be ready, even if its socket still answers.
		select {
		case <-waitDone:
			return errCodeServerExited
		default:
		}

		conn, err := dial()
		if err == nil {
			_ = conn.Close()
			return nil
		}

		select {
		case <-waitDone:
			// The loop head reports it.
		case <-deadline.C:
			return fmt.Errorf("code-server not ready after %v", cfg.StartupTimeout)
		case <-ticker.C:
		}
	}
}

// codeServerIdentity is who code-server runs as; a nil procAttr keeps Alpamon's own credentials.
type codeServerIdentity struct {
	username  string
	homeDir   string
	groupname string
	procAttr  *syscall.SysProcAttr
}

func lookupUserForCodeServer(username, groupname string) (*codeServerIdentity, error) {
	if os.Geteuid() != 0 {
		if runtime.GOOS != "darwin" && groupname == "" {
			return nil, fmt.Errorf("groupname is required")
		}
		usr, err := user.LookupId(strconv.Itoa(os.Geteuid()))
		if err != nil {
			return nil, err
		}
		requested, err := user.Lookup(username)
		if err != nil || requested.Uid != usr.Uid {
			return nil, fmt.Errorf("cannot start editor for %s: agent must run as the requested account or root", username)
		}
		return &codeServerIdentity{username: usr.Username, homeDir: usr.HomeDir, groupname: groupname}, nil
	}
	if runtime.GOOS == "darwin" {
		// The server sends a Linux group name, so macOS demotes to the user's primary group.
		var err error
		if groupname, err = primaryGroupName(username); err != nil {
			return nil, err
		}
	}
	result, err := utils.Demote(username, groupname, utils.DemoteOptions{ValidateGroup: true})
	if err != nil {
		return nil, err
	}
	if result != nil {
		return &codeServerIdentity{homeDir: result.User.HomeDir, groupname: groupname, procAttr: result.SysProcAttr}, nil
	}

	usr, err := user.Lookup(username)
	if err != nil {
		return nil, fmt.Errorf("user %s not found: %w", username, err)
	}

	return &codeServerIdentity{username: usr.Username, homeDir: usr.HomeDir, groupname: groupname}, nil
}

func primaryGroupName(username string) (string, error) {
	usr, err := user.Lookup(username)
	if err != nil {
		return "", fmt.Errorf("there is no corresponding %s username in this server: %w", username, err)
	}
	grp, err := user.LookupGroupId(usr.Gid)
	if err != nil {
		return "", fmt.Errorf("failed to lookup primary group of %s: %w", username, err)
	}
	return grp.Name, nil
}

// codeServer is one this host can run. release is its directory when Alpamon installed it.
type codeServer struct{ path, release string }

// isCodeServerInstalled reports whether an editor can start without installing the pinned release.
func isCodeServerInstalled() bool {
	prefix, isRoot, err := editorInstallLocation()
	if err != nil {
		return false
	}
	return checkInstalledRelease(pinnedEditorRelease(prefix), isRoot) == nil || !needsPinnedRelease(prefix, isRoot)
}

// needsPinnedRelease reports whether a host without the pinned release gets it. One that has only its own
// code-server keeps running that one.
func needsPinnedRelease(prefix string, isRoot bool) bool {
	return len(managedEditorReleases(prefix, isRoot)) > 0 || isEmpty(hostCodeServers(runtime.GOOS, isRoot))
}

// earlierCodeServers yields the usable releases Alpamon installed besides the pinned one, newest first.
func earlierCodeServers(prefix string, isRoot bool) iter.Seq[codeServer] {
	return func(yield func(codeServer) bool) {
		for _, name := range managedEditorReleases(prefix, isRoot) { // a set-aside one never passes the check
			release := filepath.Join(prefix, name)
			if release != pinnedEditorRelease(prefix) && checkInstalledRelease(release, isRoot) == nil && !yield(codeServer{releaseCodeServer(release), release}) {
				return
			}
		}
	}
}

func isEmpty[T any](seq iter.Seq[T]) bool {
	for range seq {
		return false
	}
	return true
}

// managedEditorReleases names the releases Alpamon installed under prefix, newest first and with set-aside
// ones included. As root it needs the marker to tell them from what somebody else put there.
func managedEditorReleases(prefix string, isRoot bool) []string {
	entries, err := os.ReadDir(prefix)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Warn().Err(err).Msg("Could not list installed code-server releases.")
		}
		return nil
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if !editorReleaseDirName.MatchString(editorReleaseTag(name)) {
			continue
		}
		release := filepath.Join(prefix, name)
		managed := hasEditorMarker(release)
		if !isRoot { // older agents left no marker, and the user may have moved a release and linked it
			info, err := os.Stat(release)
			managed = err == nil && info.IsDir()
		}
		if managed {
			names = append(names, name)
		}
	}
	slices.SortStableFunc(names, func(a, b string) int { return semver.Compare(editorReleaseTag(b), editorReleaseTag(a)) })
	return names
}

func editorReleaseTag(name string) string {
	return strings.TrimPrefix(name, editorReleaseRemovingPrefix)
}

func hasEditorMarker(release string) bool {
	dir, err := os.Lstat(release)
	if err != nil || !dir.IsDir() {
		return false
	}
	marker, err := os.Lstat(filepath.Join(release, editorReleaseMarker))
	return err == nil && marker.Mode().IsRegular()
}

func pinnedCodeServer(prefix string) codeServer {
	release := pinnedEditorRelease(prefix)
	return codeServer{releaseCodeServer(release), release}
}

func pinnedEditorRelease(prefix string) string {
	return filepath.Join(prefix, "v"+editorReleaseVersion)
}

func releaseCodeServer(release string) string {
	return filepath.Join(release, "bin", "code-server")
}

func checkInstalledRelease(release string, isRoot bool) error {
	check := checkEditorRuntime
	if isRoot {
		check = checkEditorRelease
	}
	if err := check(release); err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(release, "package.json"))
	if err != nil {
		return err
	}
	var manifest struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return fmt.Errorf("read the code-server version of %s: %w", release, err)
	}
	if "v"+manifest.Version != filepath.Base(release) {
		return fmt.Errorf("%s holds code-server %s", release, manifest.Version)
	}
	return nil
}

// checkEditorRuns starts the release's own Node.js, which fails on a host whose glibc is too old for it.
func checkEditorRuns(ctx context.Context, release string) error {
	ctx, cancel := context.WithTimeout(ctx, editorRunCheckTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(release, "lib", "node"), "--version")
	cmd.Env = []string{}
	cmd.WaitDelay = time.Second
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("code-server release cannot run on this host: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// editorInstall is one install of the pinned release. Every session that needs it shares it, and the last
// one to leave cancels it.
type editorInstall struct {
	cancel  context.CancelFunc
	waiting int // guarded by editorInstallMu
	done    chan struct{}
	err     error // set before done closes
}

// Replaced in tests.
var editorDiskUsage = disk.Usage
var editorSameFileSystem = sameFileSystem
var editorDownloadTransport http.RoundTripper = http.DefaultTransport

var editorInstallMu sync.Mutex
var currentEditorInstall *editorInstall // guarded by editorInstallMu
var editorInstallFailedAt time.Time     // guarded by editorInstallMu

// editorInstallPaused reports that an install failed a short while ago, so an earlier release goes first.
func editorInstallPaused() bool {
	editorInstallMu.Lock()
	defer editorInstallMu.Unlock()
	return !editorInstallFailedAt.IsZero() && time.Since(editorInstallFailedAt) < editorInstallPause
}

// joinEditorInstall returns the install that is running, or starts one. The caller has to call wait or leave.
func joinEditorInstall(ctx context.Context, prefix string, isRoot bool) (install *editorInstall, running bool) {
	editorInstallMu.Lock()
	defer editorInstallMu.Unlock()
	previous := currentEditorInstall
	if previous != nil && previous.waiting > 0 {
		previous.waiting++
		return previous, true
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx)) // it may outlive the session that starts it
	install = &editorInstall{cancel: cancel, waiting: 1, done: make(chan struct{})}
	currentEditorInstall = install
	safego.Go("code-server install", func() {
		if previous != nil {
			<-previous.done // canceled, but still cleaning up
		}
		install.finish(installPinnedRelease(ctx, prefix, isRoot))
	}, func() { install.finish(errors.New("code-server installation panicked")) })
	return install, false
}

func (i *editorInstall) finish(err error) {
	editorInstallMu.Lock()
	defer editorInstallMu.Unlock()
	if currentEditorInstall == i {
		currentEditorInstall = nil
	}
	if err != nil && i.waiting > 0 { // not because the last session left
		editorInstallFailedAt = time.Now()
	}
	i.err = err
	close(i.done)
}

// wait returns the result of the install, or stops waiting when ctx ends.
func (i *editorInstall) wait(ctx context.Context) error {
	defer i.leave()
	select {
	case <-i.done:
		return i.err
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func (i *editorInstall) leave() {
	editorInstallMu.Lock()
	defer editorInstallMu.Unlock()
	if i.waiting--; i.waiting == 0 {
		i.cancel()
	}
}

func installPinnedRelease(ctx context.Context, prefix string, isRoot bool) error {
	if checkInstalledRelease(pinnedEditorRelease(prefix), isRoot) == nil {
		return nil // another session installed it after this one looked
	}
	log.Info().Msg("Pinned code-server release missing or invalid, installing...")
	if err := installCodeServer(ctx, prefix, isRoot); err != nil {
		return fmt.Errorf("code-server installation failed: %w", err)
	}
	log.Info().Msg("code-server installed successfully.")
	return nil
}

// hostCodeServers yields the code-servers Alpamon did not install, in the order to try them. A root macOS
// host gets only its own install, since another account may be able to change one on PATH.
func hostCodeServers(goos string, isRoot bool) iter.Seq[string] {
	return func(yield func(string) bool) {
		if goos == "darwin" && isRoot {
			if path := releaseCodeServer(rootCodeServerPrefix); isExecutableFile(path) {
				yield(path)
			}
			return
		}
		for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
			if path, err := exec.LookPath(filepath.Join(dir, "code-server")); err == nil && filepath.IsAbs(path) && !yield(path) {
				return
			}
		}
		if home, err := os.UserHomeDir(); err == nil && !isRoot && filepath.IsAbs(home) {
			if path := filepath.Join(home, ".local", "bin", "code-server"); isExecutableFile(path) && !yield(path) {
				return
			}
		}
		for _, path := range codeServerPaths {
			if isExecutableFile(path) && !yield(path) {
				return
			}
		}
	}
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0
}

const editorReleaseRemovingPrefix = "removing-" // a release moved here can no longer be launched

var editorReleaseDirName = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
var editorProcessIDs = process.Pids

// removeStaleEditorReleases deletes the other releases a root agent installed, except one a process still runs from.
func removeStaleEditorReleases(prefix string) error {
	unused, err := setAsideStaleReleases(prefix)
	for _, dir := range unused {
		err = errors.Join(err, removeEditorRelease(dir))
	}
	return err
}

// setAsideStaleReleases moves each unused old release to a name nothing starts from and returns the new paths.
func setAsideStaleReleases(prefix string) (unused []string, err error) {
	if !editorStarts.TryLock() {
		return nil, nil // an editor is starting; a later start cleans up
	}
	defer editorStarts.Unlock()

	info, err := os.Lstat(prefix)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", prefix)
	}
	return setAsideReleases(prefix, staleEditorReleases(prefix), true)
}

// staleEditorReleases names the releases older than the pinned one, which a newer agent may still need, and
// the ones an earlier cleanup set aside.
func staleEditorReleases(prefix string) []string {
	return slices.DeleteFunc(managedEditorReleases(prefix, true), func(name string) bool {
		return name == editorReleaseTag(name) && semver.Compare(name, "v"+editorReleaseVersion) >= 0
	})
}

// setAsideReleases moves each of names that no process runs from to a name nothing starts from, and returns
// the new paths.
func setAsideReleases(prefix string, names []string, isRoot bool) (unused []string, err error) {
	if len(names) == 0 {
		return nil, nil
	}
	inUse, err := editorReleasesInUse(prefix, isRoot)
	if err != nil {
		return nil, err
	}
	var moved []string
	for _, name := range names {
		if inUse[name] {
			continue
		}
		if name != editorReleaseTag(name) { // left by an interrupted cleanup
			unused = append(unused, filepath.Join(prefix, name))
			continue
		}
		if renameErr := os.Rename(filepath.Join(prefix, name), filepath.Join(prefix, editorReleaseRemovingPrefix+name)); renameErr != nil {
			err = errors.Join(err, renameErr)
			continue
		}
		moved = append(moved, name)
	}
	if len(moved) == 0 {
		return unused, err
	}

	// A process may have started from a release between the first look and the rename, so look again.
	inUse, scanErr := editorReleasesInUse(prefix, isRoot)
	err = errors.Join(err, scanErr)
	for _, name := range moved {
		dir := filepath.Join(prefix, editorReleaseRemovingPrefix+name)
		if scanErr != nil || inUse[editorReleaseRemovingPrefix+name] {
			err = errors.Join(err, os.Rename(dir, filepath.Join(prefix, name)))
			continue
		}
		unused = append(unused, dir)
	}
	return unused, err
}

// removeEditorRelease deletes the marker last, so a later cleanup recognizes what an interrupted one left.
func removeEditorRelease(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != editorReleaseMarker {
			err = errors.Join(err, os.RemoveAll(filepath.Join(dir, entry.Name())))
		}
	}
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

// editorReleasesInUse returns the names of the directories under prefix that a process runs from. As root it
// fails when a process cannot be read. Otherwise only the agent's own account can run anything in prefix.
func editorReleasesInUse(prefix string, isRoot bool) (map[string]bool, error) {
	prefix, err := filepath.EvalSymlinks(prefix) // process paths have their links resolved
	if err != nil {
		return nil, err
	}
	pids, err := editorProcessIDs()
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	inUse := make(map[string]bool)
	for _, pid := range pids {
		proc := process.Process{Pid: pid}
		exe, err := proc.Exe()
		if isRoot && errors.Is(err, os.ErrPermission) { // root without CAP_SYS_PTRACE cannot see a demoted user's editor
			return nil, fmt.Errorf("read the executable of process %d: %w", pid, err)
		}
		if err != nil {
			continue
		}
		if rel, ok := strings.CutPrefix(exe, prefix+string(filepath.Separator)); ok {
			name, _, _ := strings.Cut(rel, string(filepath.Separator))
			inUse[name] = true
		}
	}
	return inUse, nil
}

const editorReleaseVersion = "4.151.0"
const editorReleaseMarker = ".alpamon-verified"

var tarBinaries = []string{"/usr/bin/tar", "/bin/tar"}

func findEditorTar(candidates []string) (string, error) {
	for _, path := range candidates {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return path, nil
		}
	}
	return "", fmt.Errorf("code-server installation requires tar at one of %v", candidates)
}

var editorReleaseDigests = map[string]string{
	"linux-amd64": "91df6a8166151ff511b353a9e6b55eb07ac510c72f22d1ec2b6283e97a3bdd1a",
	"linux-arm64": "c63a93feaf4f902ca3af7a0ce784777d0a0abbcfcf29376a722406696b75b4ef",
	"macos-amd64": "91fd50e7cc3671f37975b97d4ae47fd91d8e5a4a65fcc4a8c6b15dfa6b8457f8",
	"macos-arm64": "8c52d4e66586bd2ba4c5d29ebd013d9a6a6f0e66f4d7ce65f56c9d09aa78cdc5",
}

var editorInstallLocation = func() (prefix string, isRoot bool, err error) {
	if os.Geteuid() == 0 {
		return rootCodeServerPrefix, true, nil
	}
	usr, err := user.Current()
	if err != nil {
		return "", false, err
	}
	return filepath.Join(usr.HomeDir, ".local", "lib", "alpamon", "code-server"), false, nil
}

// checkEditorDiskSpace verifies that a release fits before it is downloaded. Like checkEditorResources, it
// allows the install when the free space cannot be read.
func checkEditorDiskSpace(installDir, archiveDir string) error {
	installSpace := editorReleaseSpace
	if editorSameFileSystem(installDir, archiveDir) {
		installSpace += editorArchiveSpace
	}
	for _, need := range []struct {
		dir   string
		bytes uint64
	}{{installDir, installSpace}, {archiveDir, editorArchiveSpace}} {
		if usage, err := editorDiskUsage(need.dir); err == nil && usage.Free < need.bytes {
			return fmt.Errorf("insufficient disk space in %s: %dMB available, %dMB required", need.dir, usage.Free>>20, need.bytes>>20)
		}
	}
	return nil
}

func installCodeServer(parentCtx context.Context, prefix string, isRoot bool) error {
	ctx, cancel := context.WithTimeout(parentCtx, GetCodeServerConfig().InstallTimeout)
	defer cancel()
	platform := runtime.GOOS
	if platform == "darwin" {
		platform = "macos"
	}
	platform += "-" + runtime.GOARCH
	digest, ok := editorReleaseDigests[platform]
	if !ok {
		return fmt.Errorf("no pinned code-server release for %s", platform)
	}
	tar, err := findEditorTar(tarBinaries)
	if err != nil {
		return err
	}
	if err := prepareEditorReleaseParent(prefix); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(prefix, "release-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	if err := checkEditorDiskSpace(stage, os.TempDir()); err != nil {
		return err
	}
	archive, err := os.CreateTemp("", "alpamon-editor-*.tar.gz")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(archive.Name()) }()
	defer func() { _ = archive.Close() }()
	asset := "code-server-" + editorReleaseVersion + "-" + platform + ".tar.gz"
	if err := downloadEditorArchive(ctx, "https://github.com/coder/code-server/releases/download/v"+editorReleaseVersion+"/"+asset, digest, archive, editorDownloadTransport); err != nil {
		return err
	}
	install := func() error {
		if _, err := archive.Seek(0, io.SeekStart); err != nil {
			return err
		}
		cmd := exec.CommandContext(ctx, tar, "-xzf", "-", "--no-same-owner", "--strip-components=1", "-C", stage)
		// GNU tar resolves gzip through PATH. Use the same system directories as tar lookup.
		cmd.Env = append(cmd.Environ(), "PATH=/usr/bin:/bin")
		cmd.Stdin = archive
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("extract code-server archive: %w", err)
		}
		return checkEditorRuntime(stage)
	}
	if isRoot {
		err = installRootOwnedCodeServer(stage, 0, 0, install)
	} else {
		err = install()
	}
	if err != nil {
		return err
	}
	return publishEditorRelease(stage, pinnedEditorRelease(prefix), isRoot)
}

func publishEditorRelease(stage, release string, isRoot bool) error {
	if isRoot {
		if err := verifyEditorRelease(stage); err != nil {
			return err
		}
	}
	marker, err := os.OpenFile(filepath.Join(stage, editorReleaseMarker), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := marker.Close(); err != nil {
		return err
	}
	if isRoot {
		if err := checkEditorRelease(stage); err != nil {
			return err
		}
	}
	if checkInstalledRelease(release, isRoot) == nil {
		return nil
	}
	if err := removeUnusableRelease(release, isRoot); err != nil {
		return fmt.Errorf("replace the unusable code-server release: %w", err)
	}
	return os.Rename(stage, release)
}

// removeUnusableRelease makes room for a new release, but only deletes one that Alpamon installed and that
// nothing runs from.
func removeUnusableRelease(release string, isRoot bool) error {
	if _, err := os.Lstat(release); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if !hasEditorMarker(release) {
		return fmt.Errorf("%s was not installed by Alpamon, move it elsewhere", release)
	}
	prefix, name := filepath.Dir(release), filepath.Base(release)
	for _, name := range []string{editorReleaseRemovingPrefix + name, name} { // an interrupted attempt blocks the rename
		if !hasEditorMarker(filepath.Join(prefix, name)) {
			continue
		}
		unused, err := setAsideReleases(prefix, []string{name}, isRoot)
		if err != nil {
			return err
		}
		if len(unused) == 0 {
			return fmt.Errorf("a process still runs from %s", filepath.Join(prefix, name))
		}
		if err := removeEditorRelease(unused[0]); err != nil {
			return err
		}
	}
	return nil
}

func checkEditorRuntime(dir string) error {
	for _, name := range []string{"bin/code-server", "lib/node", "package.json", "out/node/entry.js"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		executable := name == "bin/code-server" || name == "lib/node"
		if !info.Mode().IsRegular() || (executable && info.Mode().Perm()&0111 == 0) {
			return fmt.Errorf("invalid code-server runtime file: %s", name)
		}
	}
	return nil
}

var errEditorDownloadStalled = fmt.Errorf("no data for %v", editorDownloadStallTimeout)

// progressReader calls progress after every read that returned data.
type progressReader struct {
	io.Reader
	progress func()
}

func (r progressReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		r.progress()
	}
	return n, err
}

// downloadEditorArchive gives up when a connection, a response or the next part of the archive takes
// longer than editorDownloadStallTimeout. The caller's ctx limits the whole download.
func downloadEditorArchive(ctx context.Context, location, digest string, dst io.Writer, transport http.RoundTripper) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stall := time.AfterFunc(editorDownloadStallTimeout, func() { cancel(errEditorDownloadStalled) })
	defer stall.Stop()
	progress := func() { stall.Reset(editorDownloadStallTimeout) }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return err
	}
	if req.URL.Scheme != "https" {
		return errors.New("code-server download requires HTTPS")
	}
	client := http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("code-server redirect requires HTTPS")
		}
		if len(via) >= 10 {
			return errors.New("too many code-server redirects")
		}
		progress()
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download code-server (automatic installation requires outbound HTTPS to github.com and release-assets.githubusercontent.com): %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	progress()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download code-server: HTTP %d (automatic installation requires outbound HTTPS to github.com and release-assets.githubusercontent.com)", resp.StatusCode)
	}
	hash := sha256.New()
	const maxArchiveSize = 512 << 20
	n, err := io.Copy(io.MultiWriter(dst, hash), io.LimitReader(progressReader{resp.Body, progress}, maxArchiveSize+1))
	if n > maxArchiveSize {
		return fmt.Errorf("code-server archive exceeds %d bytes", maxArchiveSize)
	}
	if err != nil {
		return fmt.Errorf("read code-server archive: %w", err)
	}
	if fmt.Sprintf("%x", hash.Sum(nil)) != digest {
		return errors.New("code-server archive SHA-256 mismatch")
	}
	return nil
}

// getCodeServerArgs returns the command line arguments for code-server.
func getCodeServerArgs(socketPath string, userDataDir string) []string {
	return GetCodeServerConfig().ToArgs(socketPath, userDataDir)
}

// getCodeServerEnv returns environment variables for code-server process.
func getCodeServerEnv(homeDir string, includeXDG bool, username string) []string {
	return GetCodeServerConfig().ToEnv(homeDir, includeXDG, username)
}

// validateUserDataDirName rejects a name setupUserDataFiles could not guard.
// That helper opens the name with O_NOFOLLOW, which covers only the last path
// component: IsLocal rejects "" and anything absolute or escaping, the Base
// comparison rejects an embedded separator, and "." would still resolve to the
// home directory itself.
func validateUserDataDirName(name string) error {
	if !filepath.IsLocal(name) || name != filepath.Base(name) || name == "." {
		return fmt.Errorf("invalid user data dir name %q", name)
	}
	return nil
}

// setupUserDataDir creates the user-data-dir with config.yaml and settings.json for code-server.
// As root it tries to give what it creates to the session user, logging what it cannot.
func setupUserDataDir(ctx context.Context, homeDir, username, groupname string) (string, error) {
	cfg := GetCodeServerConfig()

	if err := validateUserDataDirName(cfg.UserDataDirName); err != nil {
		return "", err
	}
	userDataDir := filepath.Join(homeDir, cfg.UserDataDirName)

	settingsData, err := cfg.ToSettingsJSON()
	if err != nil {
		return "", fmt.Errorf("failed to marshal settings: %w", err)
	}

	var owner *userDataOwner
	if os.Getuid() == 0 {
		if uid, gid, err := lookupOwner(username, groupname); err != nil {
			log.Warn().Err(err).Msg("Failed to change ownership of user data dir.")
		} else {
			owner = &userDataOwner{uid: uid, gid: gid}
		}
	}

	// Create the directories with config.yaml (code-server daemon settings)
	// and User/settings.json (VS Code editor settings).
	if err := setupUserDataFiles(ctx, homeDir, cfg.UserDataDirName, []byte(cfg.ToConfigYAML()), settingsData, owner); err != nil {
		if owner != nil {
			err = errors.Join(append([]error{err}, owner.errs...)...)
		}
		return "", fmt.Errorf("failed to set up user data dir: %w", err)
	}

	if owner != nil {
		if err := errors.Join(append(owner.errs, chownUserDataDir(ctx, userDataDir, owner.uid, owner.gid))...); err != nil {
			log.Warn().Err(err).Msg("Failed to change ownership of user data dir.")
		}
	}

	log.Debug().Msgf("Created user data directory at %s with config.", userDataDir)
	return userDataDir, nil
}

// userDataOwner is who setupUserDataFiles hands what it creates to. A refused chown lands in errs
// rather than failing the setup: on an all_squash NFS home the session can use the files anyway.
type userDataOwner struct {
	uid, gid int
	errs     []error
}

// lookupOwner resolves username, and groupname or else username's primary group, to ids.
func lookupOwner(username, groupname string) (uid, gid int, err error) {
	usr, err := user.Lookup(username)
	if err != nil {
		return 0, 0, fmt.Errorf("user %s not found: %w", username, err)
	}

	uid, err = strconv.Atoi(usr.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid uid: %w", err)
	}

	gidStr := usr.Gid
	if groupname != "" {
		group, err := user.LookupGroup(groupname)
		if err != nil {
			return 0, 0, fmt.Errorf("group %s not found: %w", groupname, err)
		}
		gidStr = group.Gid
	}

	gid, err = strconv.Atoi(gidStr)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid gid: %w", err)
	}
	return uid, gid, nil
}

func chownUserDataDir(ctx context.Context, userDataDir string, uid, gid int) error {
	// -1: a hard link the user planted in the tree may name a file outside it.
	_, err := utils.ChownDirRecursive(ctx, userDataDir, uid, gid, -1)
	return err
}

func (m *CodeServerManager) dialSocket() (net.Conn, error) {
	dialer := net.Dialer{Timeout: codeServerReadyDialTimeout}
	conn, err := dialer.DialContext(m.ctx, "unix", m.socketPath)
	if err != nil {
		return nil, err
	}
	if err := validateEditorPeer(conn.(*net.UnixConn), m.procAttr); err != nil {
		warned := false
		m.peerWarnOnce.Do(func() {
			warned = true
			log.Warn().Err(err).Str("session", filepath.Base(filepath.Dir(m.socketPath))).Msg("Editor listener validation failed.")
		})
		if !warned {
			log.Debug().Err(err).Msg("Editor listener validation failed.")
		}
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (m *CodeServerManager) removeSocketDir() {
	m.socketCleanupMu.Lock()
	defer m.socketCleanupMu.Unlock()
	if m.socketPath == "" || m.socketRemoved {
		return
	}
	m.socketRemoved = true
	root := m.socketRoot
	if root == nil {
		return
	}
	if err := root.RemoveAll(filepath.Base(filepath.Dir(m.socketPath))); err != nil {
		log.Warn().Err(err).Msg("Failed to remove editor session directory.")
	}
	_ = root.Close()
	m.socketRoot = nil
}

func editorPassthroughEnv(key string) bool {
	switch key {
	case "ALL_PROXY", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR", "TZ":
		return true
	}
	return false
}

func editorSocketBase(goos string, euid int, runDir string) string {
	if euid != 0 {
		return filepath.Join(runDir, "editor")
	}
	if goos == "darwin" {
		return "/private/var/alpamon-editor"
	}
	return "/run/alpamon-editor"
}
