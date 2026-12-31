package utils

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/internal/safego"
)

const (
	approvalModule  = "alpacon_approval.so"
	sudoConfigLimit = 64 << 10
)

var (
	defaultSudo = &sudoCollector{root: "/", timeout: 2 * time.Second}
	sudoBanner  = regexp.MustCompile(`^(Sudo version|(?i:sudo-rs)) (([0-9]{1,5})\.([0-9]{1,5})(?:\.[0-9]{1,5})?)(?:p[0-9]+)?(?:[-+~][a-zA-Z0-9.+~_-]+)?$`)
)

type sudoProbe struct {
	done   chan struct{}
	report SudoReport
}

type sudoCollector struct {
	root    string
	uid     uint32
	timeout time.Duration

	mu       sync.Mutex
	inflight *sudoProbe
}

func (c *sudoCollector) get() *SudoReport {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	unknown := SudoReport{Schema: 1, Kind: "unknown", Plugin: "unknown"}

	// Share a running probe so a stalled filesystem cannot accumulate workers.
	c.mu.Lock()
	probe := c.inflight
	if probe == nil {
		probe = &sudoProbe{done: make(chan struct{})}
		c.inflight = probe
		finish := func(report SudoReport) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if ctx.Err() != nil {
				report = unknown
			}
			probe.report = report
			c.inflight = nil
			close(probe.done)
		}
		safego.Go("sudo report", func() { finish(c.collect(ctx)) }, func() { finish(unknown) })
	}
	c.mu.Unlock()

	select {
	case <-probe.done:
		if ctx.Err() == nil {
			report := probe.report
			return &report
		}
	case <-ctx.Done():
	}
	result := unknown
	return &result
}

func (c *sudoCollector) collect(ctx context.Context) SudoReport {
	report := SudoReport{Schema: 1, Kind: "unknown", Plugin: "unknown"}
	for _, dir := range filepath.SplitList(DefaultPath()) {
		// An empty, group-writable /usr/local must not hide /usr/bin/sudo.
		candidate := filepath.Join(dir, "sudo")
		if _, err := os.Lstat(filepath.Join(c.root, candidate)); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return report
		}
		path, info, err := c.trustedFile(candidate)
		if err != nil {
			return report
		}
		if info.Mode().Perm()&0111 == 0 {
			continue
		}
		// The first executable wins, even when its banner is unreadable.
		banner, ok := sudoVersion(ctx, path)
		match := sudoBanner.FindStringSubmatch(banner)
		if match == nil {
			return report
		}
		report.Version = match[2]
		report.Kind = "sudo"
		if match[1] != "Sudo version" {
			report.Kind = "sudo-rs"
		}
		major, majorErr := strconv.Atoi(match[3])
		minor, minorErr := strconv.Atoi(match[4])
		if majorErr != nil || minorErr != nil {
			return report
		}
		if report.Kind != "sudo" || major < 1 || major == 1 && minor < 9 {
			report.Plugin, report.Reason = "inactive", "not_supported"
			return report
		}
		report.Plugin, report.Reason = c.plugin()
		if !ok && report.Plugin == "active" {
			report.Plugin = "unknown"
		}
		return report
	}
	return SudoReport{Schema: 1, Kind: "none", Plugin: "inactive", Reason: "not_supported"}
}

// Walk links one component at a time so even a directory left by ".."
// must pass the ownership and permission checks.
func (c *sudoCollector) trustedFile(path string) (string, os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", nil, os.ErrInvalid
	}
	dir := "/"
	links := 0
	for rest := path[1:]; rest != ""; {
		var name string
		name, rest, _ = strings.Cut(rest, "/")
		if name == ".." {
			dir = filepath.Dir(dir)
			continue
		}
		if name == "." || name == "" {
			continue
		}
		current := filepath.Join(dir, name)
		full := filepath.Join(c.root, current)
		info, err := os.Lstat(full)
		if err != nil {
			return "", nil, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != c.uid {
			return "", nil, os.ErrPermission
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if links >= 40 {
				return "", nil, os.ErrInvalid
			}
			links++
			target, err := os.Readlink(full)
			if err != nil {
				return "", nil, err
			}
			if filepath.IsAbs(target) {
				dir = "/"
			}
			if rest != "" {
				target += "/" + rest
			}
			rest = target
			continue
		}
		if info.Mode().Perm()&0022 != 0 {
			return "", nil, os.ErrPermission
		}
		if rest == "" && info.Mode().IsRegular() {
			return full, info, nil
		}
		if !info.IsDir() {
			return "", nil, os.ErrInvalid
		}
		dir = current
	}
	return "", nil, os.ErrInvalid
}

func (c *sudoCollector) plugin() (string, string) {
	path, _, err := c.trustedFile("/etc/sudo.conf")
	if errors.Is(err, os.ErrNotExist) {
		return "inactive", "not_configured"
	}
	if err != nil {
		return "unknown", ""
	}
	f, err := os.Open(path)
	if err != nil {
		return "unknown", ""
	}
	data, err := io.ReadAll(io.LimitReader(f, sudoConfigLimit+1))
	closeErr := f.Close()
	if err != nil || closeErr != nil || len(data) > sudoConfigLimit {
		return "unknown", ""
	}
	module, reason := approvalPath(string(data))
	if reason != "" {
		return "inactive", reason
	}
	_, info, err := c.trustedFile(module)
	if errors.Is(err, os.ErrNotExist) {
		return "inactive", "file_missing"
	}
	if err != nil || info.Size() == 0 {
		return "unknown", ""
	}
	return "active", ""
}

// sudo -V can print several pages. Only its first line identifies the binary.
type sudoOutput struct {
	data [256]byte
	n    int
}

func (w *sudoOutput) Write(p []byte) (int, error) {
	w.n += copy(w.data[w.n:], p)
	return len(p), nil
}

// GetSudoReport probes sudo on every report. Overlapping calls share the result.
func GetSudoReport() *SudoReport {
	return defaultSudo.get()
}

func sudoVersion(ctx context.Context, path string) (string, bool) {
	var output sudoOutput
	cmd := exec.CommandContext(ctx, path, "-V")
	cmd.Args[0] = "sudo"
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdout = &output
	cmd.WaitDelay = 100 * time.Millisecond
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", false
	}
	banner, _, _ := strings.Cut(string(output.data[:output.n]), "\n")
	if len(banner) == len(output.data) {
		return "", false
	}
	return banner, err == nil
}

func approvalPath(config string) (string, string) {
	var module string
	reason := "not_configured"
	for line := range strings.SplitSeq(config, "\n") {
		line = strings.TrimLeft(line, " \t")
		line, commented := strings.CutPrefix(line, "#")
		line, _, _ = strings.Cut(line, "#")
		// A continuation can change where a directive starts. Only accept
		// ordinary ASCII separators in a directive, even in a UTF-8 locale.
		if !commented {
			for _, r := range line {
				if r == '\\' || r > '~' || r < ' ' && r != '\t' {
					return "", ""
				}
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || !strings.EqualFold(fields[0], "Plugin") || filepath.Base(fields[2]) != approvalModule {
			continue
		}
		if commented {
			reason = "commented_out"
			continue
		}
		// Relative names depend on sudo's build-specific plugin directory.
		if module != "" || fields[1] != "approval_plugin" || !filepath.IsAbs(fields[2]) {
			return "", ""
		}
		module = fields[2]
	}
	if module == "" {
		return "", reason
	}
	return module, ""
}
