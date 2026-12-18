package runner

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/alpacax/alpamon/v2/pkg/utils"
)

// capabilityFileExec names the verified file lane: commands with shell "file".
const capabilityFileExec = "file_exec"

var newFilesHostClient = utils.NewHTTPClient

// agentCapabilities lists the execution lanes compiled into this build, then
// the control protocols every build speaks. Build constraints decide it,
// never the version string, and it is never nil, so the key always marshals
// as a list.
func agentCapabilities() []string {
	capabilities := []string{}
	if fileExecCompiled {
		capabilities = append(capabilities, capabilityFileExec)
	}
	return append(capabilities, capabilityWorkSessionControl)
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

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://files."+root+"/healthz", nil)
	if err != nil {
		return false
	}
	// Use the transfer transport without the workspace session's credentials.
	client := newFilesHostClient()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 3))
	return err == nil && ctx.Err() == nil && string(body) == "ok"
}
