package utils

import (
	"bytes"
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
	"sync/atomic"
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

type sudoCollector struct {
	root    string
	uid     uint32
	timeout time.Duration
	busy    sync.Mutex

	invalidated atomic.Bool
	path        string
	binary      fileStamp
	checked     time.Time
	banner      string
}

func (c *sudoCollector) get() *SudoReport {
	// A stalled filesystem must neither block commissioning nor accumulate workers.
	unknown := SudoReport{Schema: 1, Kind: "unknown", Plugin: "unknown"}
	if !c.busy.TryLock() {
		return &unknown
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	result := make(chan SudoReport, 1)
	finish := func(report SudoReport) {
		c.busy.Unlock()
		result <- report
	}
	safego.Go("sudo report", func() { finish(c.collect(ctx)) }, func() { finish(unknown) })
	select {
	case report := <-result:
		if ctx.Err() == nil {
			return &report
		}
		return &unknown
	case <-ctx.Done():
		return &unknown
	}
}

func (c *sudoCollector) collect(ctx context.Context) SudoReport {
	report := SudoReport{Schema: 1, Kind: "unknown", Plugin: "unknown"}
	for _, dir := range filepath.SplitList(DefaultPath()) {
		path, info, err := c.trustedFile(filepath.Join(dir, "sudo"), true)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return report
		}
		if info.Mode().Perm()&0111 == 0 {
			continue
		}
		// The first executable wins, even when its banner is unreadable.
		banner, ok := c.version(ctx, path, info)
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

// Check each parent before following a login alternative. Reject symlinked
// configuration and modules, where a different target could change the answer.
func (c *sudoCollector) trustedFile(path string, follow bool) (string, os.FileInfo, error) {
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
			if !follow || links >= 40 {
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

func (c *sudoCollector) version(ctx context.Context, path string, info os.FileInfo) (string, bool) {
	stamp := stampOf(info)
	if !c.invalidated.Swap(false) && c.path == path && c.binary == stamp && time.Since(c.checked) < 5*time.Minute {
		return c.banner, true
	}
	c.path = ""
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
	if err == nil && sudoBanner.MatchString(banner) {
		c.path, c.binary, c.checked, c.banner = path, stamp, time.Now(), banner
	}
	return banner, err == nil
}

func (c *sudoCollector) plugin() (string, string) {
	path, info, err := c.trustedFile("/etc/sudo.conf", false)
	if errors.Is(err, os.ErrNotExist) {
		return "inactive", "not_configured"
	}
	if err != nil || info.Size() > sudoConfigLimit {
		return "unknown", ""
	}
	f, err := os.Open(path)
	if err != nil {
		return "unknown", ""
	}
	data, err := io.ReadAll(io.LimitReader(f, sudoConfigLimit+1))
	closeErr := f.Close()
	if err != nil || closeErr != nil || len(data) > sudoConfigLimit || bytes.IndexByte(data, 0) >= 0 {
		return "unknown", ""
	}
	module, reason := approvalPath(string(data))
	if reason != "" {
		return "inactive", reason
	}
	_, info, err = c.trustedFile(module, false)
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

// GetSudoReport refreshes the configuration and file checks on every report.
// Only successful version probes of the same executable are cached.
func GetSudoReport() *SudoReport {
	return defaultSudo.get()
}

func invalidateSudoCache() {
	defaultSudo.invalidated.Store(true)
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
