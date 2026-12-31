package runner

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/alpacax/alpamon/v2/internal/fileinstall"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/signing"
	"github.com/alpacax/alpamon/v2/pkg/utils"
)

// capabilityFileExec names the verified file lane: commands with shell "file".
const capabilityFileExec = "file_exec"

// capabilityInstallFile names the subcommand /usr/bin/alpamon install-file.
const capabilityInstallFile = "install_file"

// capabilityWebFTPMultipart says file transfers follow the fields of common.Multipart.
const capabilityWebFTPMultipart = "webftp_multipart"

// installFileAvailable is replaced in tests, which run without root.
var installFileAvailable = fileinstall.Available

var planStepCanSetIdentity = func() bool { return os.Getuid() == 0 && os.Geteuid() == 0 && platformPlanStepPrivileges() }

var newFilesHostClient = utils.NewHTTPClient

var lastFilesHostProbe struct {
	sync.Mutex
	host      string
	reachable bool
}

func planStepConfigured() bool {
	return planStepCanSetIdentity() &&
		config.GlobalSettings.ID != "" && config.GlobalSettings.AIServerURL != ""
}

// Keep the per-delivery files host probe out of local readiness checks.
func agentCapabilities() []string {
	capabilities := []string{}
	if fileExecCompiled {
		capabilities = append(capabilities, capabilityFileExec)
	}
	if installFileAvailable() {
		capabilities = append(capabilities, capabilityInstallFile)
	}
	capabilities = append(capabilities, capabilityWorkSessionControl, capabilityWebFTPMultipart)
	if planStepConfigured() {
		if store := localPlanStepStore(); store != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if store.CanAdmit(ctx) {
				capabilities = append(capabilities, signing.PlanStepSignatureV1)
			}
		}
	}
	return capabilities
}

func reportCapabilities(ctx context.Context, serverURL string, base []string) []string {
	if !filesHostReachable(ctx, serverURL) {
		return base
	}
	return append(slices.Clip(base), "files_host_reachable")
}

func filesHostReachable(ctx context.Context, serverURL string) bool {
	server, err := url.Parse(serverURL)
	if err != nil || (server.Scheme != "https" && server.Scheme != "http") {
		return false
	}
	host, err := idna.Lookup.ToASCII(server.Hostname())
	if err != nil || net.ParseIP(strings.TrimSuffix(host, ".")) != nil {
		return false
	}
	label, root, ok := strings.Cut(host, ".")
	if !ok || label == "" || root == "" || strings.Contains(host, "..") {
		return false
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimSuffix(root, "."))
	if err != nil {
		return false
	}

	filesHost := "files." + root
	for _, name := range []string{host, filesHost} {
		if registered, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimSuffix(name, ".")); err != nil || registered != domain {
			return false
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	errorClass := probeFilesHost(probeCtx, filesHost)
	if ctx.Err() != nil {
		return false
	}
	if probeCtx.Err() != nil {
		errorClass = "timeout"
	}
	reachable := errorClass == ""
	lastFilesHostProbe.Lock()
	changed := lastFilesHostProbe.host != filesHost || lastFilesHostProbe.reachable != reachable
	lastFilesHostProbe.host, lastFilesHostProbe.reachable = filesHost, reachable
	lastFilesHostProbe.Unlock()
	if changed {
		log.Debug().Str("host", filesHost).Bool("reachable", reachable).Str("error_class", errorClass).
			Msg("WebFTP files host reachability changed.")
	}
	return reachable
}

func probeFilesHost(ctx context.Context, host string) (errorClass string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/healthz", nil)
	if err != nil {
		return "request"
	}
	// Use the transfer transport without the workspace session's credentials.
	client := newFilesHostClient()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return "transport"
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "http_status"
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 3))
	if err != nil {
		return "read"
	}
	if string(body) != "ok" {
		return "body"
	}
	return ""
}
