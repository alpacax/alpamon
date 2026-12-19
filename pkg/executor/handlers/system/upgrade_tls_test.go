package system

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/alpacax/alpamon/v2/internal/testutil"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/updater"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/gorilla/websocket"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const tlsFailure = "Upgrade stopped before installation: TLS check failed. "

func assertTLSRefusalLine(t *testing.T, output, cause, path string) {
	t.Helper()
	first, _, _ := strings.Cut(output, "\n")
	if cause == "route unavailable" {
		assert.Equal(t, tlsFailure+cause+". Retry, and check the network and proxy. Configuration file: "+path+". See https://docs.alpacax.com/reference/agent-configuration/#tls-verification.", first)
		return
	}
	assert.Equal(t, tlsFailure+cause+". Add to [ssl] in "+path+
		": verify = true and ca_cert = /path/to/ca.pem. See https://docs.alpacax.com/reference/agent-configuration/#tls-verification.", first)
}

func upgradeConfig(t *testing.T, server, ssl string) string {
	t.Helper()
	level := zerolog.GlobalLevel()
	t.Cleanup(func() { zerolog.SetGlobalLevel(level) })
	original := config.GlobalSettings
	t.Cleanup(func() { config.GlobalSettings = original })
	path := filepath.Join(t.TempDir(), "agent.conf")
	require.NoError(t, os.WriteFile(path, []byte("[server]\nurl = "+server+"\nid = test\nkey = private-value\n[ssl]\n"+ssl), 0600))
	config.InitSettings(config.LoadConfig([]string{path}, "/ws", "/control"))
	return path
}

func TestUpgradeTLSPreflight(t *testing.T) {
	trusted, ca := testutil.LoopbackCertificate(t)
	other, _ := testutil.LoopbackCertificate(t)
	for _, tc := range []struct {
		name        string
		untrustedWS bool
	}{
		{"untrusted WebSocket", true},
		{"trusted routes", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgApt)
			var rest, ws atomic.Int32
			srv := testutil.NewUnstartedProbeServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Empty(t, r.Header.Get("Authorization"))
				assert.Empty(t, r.Header.Get("Cookie"))
				assert.Empty(t, r.URL.RawQuery)
				if websocket.IsWebSocketUpgrade(r) {
					ws.Add(1)
				} else {
					rest.Add(1)
				}
				w.WriteHeader(http.StatusUnauthorized)
			}))
			srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				cert := trusted
				if tc.untrustedWS && rest.Load() > 0 {
					cert = other
				}
				return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
			}}
			srv.StartTLS()
			defer srv.Close()
			path := upgradeConfig(t, srv.URL, "verify = bad-value\nca_cert = "+ca)
			code, out, err := h.upgrade(t, nil)
			assert.Equal(t, int32(1), rest.Load())
			if tc.untrustedWS {
				assert.ErrorContains(t, err, "unknown issuer")
				assert.NotZero(t, code)
				assertTLSRefusalLine(t, out, "unknown issuer", path)
				assert.NotContains(t, out, "private-value")
				assert.NotContains(t, out, "bad-value")
				assert.Empty(t, h.exec.GetExecutedCommands())
			} else {
				require.NoError(t, err)
				assert.Zero(t, code)
				assert.Positive(t, ws.Load())
				assert.NotEmpty(t, h.exec.GetExecutedCommands())
			}
		})
	}
}

func TestPinnedUpgradeTLSRefusal(t *testing.T) {
	for _, manager := range []string{utils.PkgApt, utils.PkgNone} {
		t.Run(manager, func(t *testing.T) {
			h := newPinnedHarness(t, manager)
			path := upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing-private-file")
			h.handler.pinnedUpdateFn = func(context.Context, updater.PinnedRequest, updater.Options) error {
				assert.Fail(t, "unexpected binary update")
				return errors.New("unexpected update")
			}
			code, out, err := h.upgrade(t, &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-1"})
			assert.ErrorContains(t, err, tlsFailure)
			assert.NotZero(t, code)
			assertTLSRefusalLine(t, out, "invalid bundle", path)
			assert.NotContains(t, out, "missing-private-file")
			assert.Empty(t, h.exec.GetExecutedCommands())
			assert.Empty(t, h.sm.restarts)
			assert.Empty(t, h.sm.guards)
			assert.Empty(t, h.sm.disarmed)
			marker, err := updater.LoadPending()
			require.NoError(t, err)
			assert.Nil(t, marker)
			report := h.lastReport(t)
			assert.Equal(t, updater.OutcomeFailed, report.Outcome)
			assert.Equal(t, "att-1", report.AttemptID)
			assert.Equal(t, out, report.Detail)
		})
	}
}

func TestLegacyUpgradeTLSRefusal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cmd    common.CommandType
		latest string
	}{
		{"agent upgrade", common.Upgrade, "v2.5.0"},
		{"system update with new agent", common.Update, "v2.5.0"},
		{"system update with unreadable pointer", common.Update, ""},
		{"system update with current agent", common.Update, "v2.4.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgApt)
			h.versions.LatestVersion = tc.latest
			path := upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing-private-file")
			code, out, err := h.handler.Execute(t.Context(), tc.cmd.String(), &common.CommandArgs{})
			if tc.cmd == common.Update {
				require.NoError(t, err)
				assert.Zero(t, code)
				assert.Zero(t, h.versions.LatestCalls)
				commands := h.exec.GetExecutedCommands()
				require.Len(t, commands, 4)
				assert.Equal(t, []string{"hold", "alpamon"}, commands[1].Args)
				assert.Equal(t, "sh", commands[2].Name)
				assert.Contains(t, strings.Join(commands[2].Args, " "), "apt-get upgrade")
				assert.Equal(t, []string{"unhold", "alpamon"}, commands[3].Args)
				result, notice, _ := strings.Cut(out, "\nAlpamon was excluded from this system update.\n")
				assert.Equal(t, "Mock success", result)
				assertTLSRefusalLine(t, notice, "invalid bundle", path)
				return
			}
			assert.ErrorContains(t, err, tlsFailure)
			assert.NotZero(t, code)
			assertTLSRefusalLine(t, out, "invalid bundle", path)
			assert.Empty(t, h.exec.GetExecutedCommands())
			assert.Empty(t, h.api.posts())
		})
	}
}

func TestUpgradeTLSRefusalFirstLine(t *testing.T) {
	// A plain HTTP listener cannot complete the requested TLS handshake.
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	path := upgradeConfig(t, "https"+strings.TrimPrefix(srv.URL, "http"), "")
	target := &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-1"}
	for _, tc := range []struct {
		name, manager string
		target        *common.UpgradeTarget
	}{
		{"legacy", utils.PkgApt, nil},
		{"SelfUpdate", utils.PkgBrew, nil},
		{"pinned package", utils.PkgApt, target},
		{"pinned binary", utils.PkgNone, target},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPinnedHarness(t, tc.manager)
			h.handler.selfUpdateFn = updater.SelfUpdate
			if tc.manager == utils.PkgBrew {
				// Prevent a download even if SelfUpdate skips its check.
				h.versions.LatestVersion = "invalid-tag"
			}
			expired, cancel := context.WithTimeout(t.Context(), 0)
			defer cancel()
			for _, ctx := range []context.Context{t.Context(), expired} {
				code, out, err := h.handler.Execute(ctx, common.Upgrade.String(), &common.CommandArgs{Upgrade: tc.target})
				require.Error(t, err)
				assert.NotZero(t, code)
				assertTLSRefusalLine(t, out, "route unavailable", path)
				if ctx.Err() != nil {
					timeoutCode, banner, _ := common.TimeoutError(common.UpgradeTimeout)
					assert.Equal(t, timeoutCode, code)
					_, rest, _ := strings.Cut(out, "\n")
					assert.Equal(t, banner, rest)
				}
				assert.Empty(t, h.exec.GetExecutedCommands())
			}
		})
	}
}

func TestUpgradeTLSAlreadyCurrent(t *testing.T) {
	for _, tc := range []struct {
		name        string
		pinned, pam bool
	}{
		{"legacy", false, false}, {"pinned", true, false}, {"PAM only", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgApt)
			h.versions.LatestVersion = "v2.4.0"
			if tc.pam {
				h.versions.PamVersion = "2.1.0"
			}
			upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing-private-file")
			var target *common.UpgradeTarget
			if tc.pinned {
				target = &common.UpgradeTarget{TargetVersion: "2.4.0", AttemptID: "att-1"}
			}
			code, out, err := h.upgrade(t, target)
			require.NoError(t, err)
			assert.Zero(t, code)
			assert.Contains(t, out, tlsFailure+"invalid bundle.")
			assert.Contains(t, out, "A future Alpamon upgrade would report the following.\n"+tlsFailure)
			if tc.pinned {
				assert.Equal(t, updater.OutcomeSucceeded, h.lastReport(t).Outcome)
			}
			if tc.pam {
				assert.NotNil(t, findExecutedAptInstall(h.exec))
			} else {
				assert.Empty(t, h.exec.GetExecutedCommands())
			}
		})
	}
}

const skipFirstLine = "System update skipped: TLS check failed and Alpamon could not be held back."

func TestSystemUpdateSkipFirstLine(t *testing.T) {
	for _, tc := range []struct{ manager, hold string }{
		{utils.PkgApt, "apt-mark hold alpamon"},
		{utils.PkgZypper, "zypper --non-interactive al alpamon"},
		{utils.PkgBrew, "brew pin alpamon"},
	} {
		t.Run(tc.manager, func(t *testing.T) {
			h := newPinnedHarness(t, tc.manager)
			path := upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
			h.exec.SetResult(tc.hold, 1, "", errors.New("hold failed"))
			h.exec.SetResult("brew list --formula -1", 0, "alpamon\n", nil)
			h.exec.SetResult("sh -c brew outdated --quiet 2>/dev/null", 2, "diagnostic", nil)

			code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
			assert.Error(t, err)
			assert.Equal(t, 1, code)
			lines := strings.SplitN(out, "\n", 3)
			require.Len(t, lines, 3)
			assert.Equal(t, skipFirstLine, lines[0])
			assertTLSRefusalLine(t, lines[1], "invalid bundle", path)
			assert.Contains(t, lines[2], "temporary package hold failed")
			assert.Contains(t, lines[2], updater.PackageHoldPath())
			if tc.manager == utils.PkgBrew {
				assert.True(t, h.ran("brew", "pin", "alpamon"))
				assert.True(t, h.ran("sh", "-c", "brew outdated --quiet 2>/dev/null"))
				assert.Contains(t, lines[2], "Could not list outdated Homebrew packages.")
				assert.False(t, h.ran("sh", "-c", "brew upgrade"))
			} else {
				assert.False(t, h.exec.Invoked("sh"))
			}
		})
	}
}

func TestSystemUpdateWithoutTLSRefusal(t *testing.T) {
	cert, ca := testutil.LoopbackCertificate(t)
	srv := testutil.NewUnstartedProbeServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	for _, tc := range []struct{ manager, update string }{
		{utils.PkgApt, "apt-get upgrade"},
		{utils.PkgZypper, "zypper --non-interactive update"},
		{utils.PkgYum, "yum update -y"},
		{utils.PkgBrew, "brew upgrade"},
	} {
		for _, settings := range []struct{ name, ssl string }{
			{"verified routes", "ca_cert = " + ca},
			{"explicit true", "verify = true"},
			{"explicit false", "verify = false"},
		} {
			t.Run(tc.manager+"/"+settings.name, func(t *testing.T) {
				h := newPinnedHarness(t, tc.manager)
				upgradeConfig(t, srv.URL, settings.ssl)
				require.NoError(t, updater.SetPackageHold(updater.HoldConfirmed))
				list, hold, release := packageHoldCommands()
				for _, args := range [][]string{list, hold, release} {
					if len(args) > 0 {
						h.exec.SetResult(strings.Join(args, " "), 1, "", errors.New("hold command failed"))
					}
				}
				h.exec.SetResult("brew list --formula -1", 1, "", errors.New("list failed"))
				h.exec.SetResult("sh -c brew outdated --quiet 2>/dev/null", 1, "", errors.New("outdated failed"))
				code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
				require.NoError(t, err)
				assert.Zero(t, code)
				assert.NotContains(t, out, skipFirstLine)
				assert.NotContains(t, out, tlsFailure)
				commands := h.exec.GetExecutedCommands()
				require.Len(t, commands, 1)
				assert.Equal(t, "sh", commands[0].Name)
				assert.Contains(t, strings.Join(commands[0].Args, " "), tc.update)
				assert.NotContains(t, strings.Join(commands[0].Args, " "), "--exclude")
			})
		}
	}
}

func TestSystemUpdatePackageSelection(t *testing.T) {
	t.Run("failed filtered brew transaction is not a skip", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgBrew)
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		h.exec.SetResult("brew list --formula -1", 0, "alpamon", nil)
		h.exec.SetResult("brew pin alpamon", 1, "", errors.New("pin failed"))
		h.exec.SetResult("sh -c brew outdated --quiet 2>/dev/null", 0, "alpamon\nother\n", nil)
		h.exec.SetResult("brew upgrade -- other", 3, "transaction failed", errors.New("upgrade failed"))
		code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		assert.ErrorContains(t, err, "upgrade failed")
		assert.Equal(t, 3, code)
		assert.Contains(t, out, "transaction failed")
		assert.Contains(t, out, tlsFailure)
		assert.NotContains(t, out, skipFirstLine)
	})
	for _, tc := range []struct {
		name, manager, query, existing, hold, release, update string
	}{
		{"apt", utils.PkgApt, "apt-mark showhold", "alpamon", "apt-mark hold alpamon", "apt-mark unhold alpamon", "apt-get upgrade"},
		{"zypper", utils.PkgZypper, "zypper --non-interactive locks", "1 | alpamon | package | (any)", "zypper --non-interactive al alpamon", "zypper --non-interactive rl alpamon", "zypper --non-interactive update"},
		{"brew", utils.PkgBrew, "brew list --pinned", "alpamon", "brew pin alpamon", "brew unpin alpamon", "brew upgrade"},
	} {
		for _, scenario := range []string{"success", "failure", "already held", "hold failed", "release failed"} {
			t.Run(tc.name+"/"+scenario, func(t *testing.T) {
				h := newPinnedHarness(t, tc.manager)
				h.versions.LatestVersion = "v2.4.0"
				upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
				h.exec.SetResult("brew list --formula -1", 0, "alpamon\n", nil)
				h.exec.SetResult(tc.query, 0, "alpamon-pam\n", nil)
				switch scenario {
				case "already held":
					h.exec.SetResult(tc.query, 0, tc.existing+"\n", nil)
				case "hold failed":
					h.exec.SetResult(tc.hold, 1, "", errors.New("hold failed"))
					const outdated = "alpamon\ntap/tools/alpamon\nalpamon-pam\nother\n"
					h.exec.SetResult("brew outdated --quiet", 0, "Warning: auto-update failed\n"+outdated, nil)
					h.exec.SetResult("sh -c brew outdated --quiet 2>/dev/null", 0, outdated, nil)
				case "release failed":
					h.exec.SetResult(tc.release, 1, "", errors.New("release failed"))
				}
				exec := &updateRecorder{MockCommandExecutor: h.exec, fail: scenario == "failure"}
				h.handler.Executor = exec
				code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
				if scenario == "hold failed" {
					assert.Contains(t, out, updater.PackageHoldPath())
					assert.Contains(t, out, tlsFailure)
					if tc.manager == utils.PkgBrew {
						require.NoError(t, err)
						assert.Zero(t, code)
						assert.NotContains(t, out, skipFirstLine)
						assert.True(t, h.ran("sh", "-c", "brew outdated --quiet 2>/dev/null"))
						assert.True(t, h.ran("brew", "upgrade", "--", "alpamon-pam", "other"))
						assert.False(t, h.ran("sh", "-c", "brew upgrade"))
						return
					}
					assert.NotZero(t, code)
					assert.Error(t, err)
					assert.Contains(t, out, "System update skipped")
					assert.False(t, h.exec.Invoked("sh"))
					assert.False(t, exec.cleanupActive)
					return
				}
				if scenario == "failure" {
					assert.NotZero(t, code)
					assert.Error(t, err)
				} else {
					assert.Zero(t, code)
					require.NoError(t, err)
				}
				assert.Contains(t, out, tlsFailure)
				assert.NotContains(t, out, skipFirstLine)
				if scenario == "release failed" {
					assert.Contains(t, out, updater.PackageHoldPath())
					state, err := updater.PackageHold()
					require.NoError(t, err)
					assert.Equal(t, updater.HoldConfirmed, state)
				}
				assert.True(t, exec.latchAvailable)
				var actions []string
				for _, c := range h.exec.GetExecutedCommands() {
					cmd := strings.Join(append([]string{c.Name}, c.Args...), " ")
					if c.Name == "sh" {
						assert.Contains(t, cmd, tc.update)
						actions = append(actions, "update")
					} else if cmd == tc.hold || cmd == tc.release {
						actions = append(actions, cmd)
					}
				}
				if scenario == "already held" {
					assert.Equal(t, []string{"update"}, actions)
				} else {
					assert.Equal(t, []string{tc.hold, "update", tc.release}, actions)
				}
			})
		}
	}
	t.Run("yum", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgYum)
		h.versions.LatestVersion = "v2.4.0"
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.Zero(t, code)
		assert.Contains(t, out, tlsFailure)
		assert.NotContains(t, out, skipFirstLine)
		assert.True(t, h.ran("sh", "-c", "yum update -y --exclude=alpamon"))
	})
	t.Run("repository-specific zypper lock", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgZypper)
		setPackageManagerAndID(t, utils.PkgZypper, "opensuse-tumbleweed")
		h.versions.LatestVersion = "2.4.0"
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		const prior = "1 | alpamon | package | old-repo\n2 | alpamon | patch | (any)\n"
		h.exec.SetResult("zypper --non-interactive locks", 0, prior, nil)
		h.handler.Executor = &updateRecorder{MockCommandExecutor: h.exec, locks: prior + "3 | alpamon | package | (any)\n"}
		code, _, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.Zero(t, code)
		assert.True(t, h.ran("zypper", "--non-interactive", "al", "alpamon"))
		assert.True(t, h.ran("sh", "-c", "zypper --non-interactive refresh && zypper --non-interactive dup"))
		assert.True(t, h.ran("zypper", "--non-interactive", "rl", "3"))
		assert.False(t, h.ran("zypper", "--non-interactive", "rl", "alpamon"))
	})
	t.Run("canceled apt update", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		h.versions.LatestVersion = "v2.4.0"
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		exec := &updateRecorder{MockCommandExecutor: h.exec, cancel: cancel}
		h.handler.Executor = exec
		code, out, err := h.handler.Execute(ctx, common.Update.String(), &common.CommandArgs{})
		assert.ErrorIs(t, err, context.Canceled)
		assert.NotZero(t, code)
		assert.Contains(t, out, tlsFailure)
		assert.True(t, exec.cleanupActive)
	})
	t.Run("a failed hold cannot claim an external hold", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		h.versions.LatestVersion = "v2.4.0"
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		exec := &updateRecorder{MockCommandExecutor: h.exec, interruptHold: cancel}
		h.handler.Executor = exec
		code, out, err := h.handler.Execute(ctx, common.Update.String(), &common.CommandArgs{})
		assert.ErrorIs(t, err, context.Canceled)
		assert.NotZero(t, code)
		assert.False(t, h.exec.Invoked("sh"))
		assert.False(t, h.ran("apt-mark", "unhold", "alpamon"))
		assert.Contains(t, out, "Check the Alpamon package hold")
		state, err := updater.PackageHold()
		require.NoError(t, err)
		assert.Equal(t, updater.HoldStarted, state)
	})
	t.Run("release fails after timeout", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		h.versions.LatestVersion = "v2.4.0"
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		h.exec.SetResult("apt-mark unhold alpamon", 1, "", errors.New("release failed"))
		ctx, cancel := context.WithTimeout(t.Context(), 0)
		defer cancel()
		code, out, err := h.handler.Execute(ctx, common.Update.String(), &common.CommandArgs{})
		assert.Error(t, err)
		assert.Equal(t, 124, code)
		assert.Contains(t, out, "Could not release the temporary Alpamon package hold.")
		assert.Contains(t, out, filepath.Join(filepath.Dir(updater.MarkerPath()), "system-update.hold"))
		assert.Contains(t, out, tlsFailure)
	})
}

func TestSystemUpdateAfterInterruptedHold(t *testing.T) {
	for _, tc := range []struct {
		name    string
		trusted bool
	}{
		{"verified", true},
		{"refused", false},
	} {
		t.Run("invalid record without hold/"+tc.name, func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgApt)
			cert, ca := testutil.LoopbackCertificate(t)
			srv := testutil.NewUnstartedProbeServer(http.NotFoundHandler())
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
			srv.StartTLS()
			defer srv.Close()
			if !tc.trusted {
				ca = "missing"
			}
			upgradeConfig(t, srv.URL, "ca_cert = "+ca)
			require.NoError(t, os.WriteFile(updater.PackageHoldPath(), []byte("invalid"), 0600))
			h.exec.SetResult("apt-mark showhold", 0, "other-package", nil)
			code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
			require.NoError(t, err)
			assert.Zero(t, code)
			assert.True(t, h.exec.Invoked("sh"))
			if tc.trusted {
				assert.NotContains(t, out, tlsFailure)
				assert.False(t, h.exec.Invoked("apt-mark"))
				data, err := os.ReadFile(updater.PackageHoldPath())
				require.NoError(t, err)
				assert.Equal(t, "invalid", string(data))
				_, err = os.Stat(updater.PackageHoldPath() + ".lock")
				assert.ErrorIs(t, err, os.ErrNotExist)
			} else {
				assert.Contains(t, out, tlsFailure)
				assert.True(t, h.ran("apt-mark", "hold", "alpamon"))
				assert.True(t, h.ran("apt-mark", "unhold", "alpamon"))
				_, err = os.Stat(updater.PackageHoldPath())
				assert.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
	t.Run("unavailable lock without hold", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows uses an in-process lock without a lock file.")
		}
		h := newPinnedHarness(t, utils.PkgApt)
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		require.NoError(t, os.Mkdir(updater.PackageHoldPath()+".lock", 0700))
		h.handler.Executor = &updateRecorder{MockCommandExecutor: h.exec, duringUpdate: func() {
			_, err := os.Stat(updater.PackageHoldPath())
			assert.ErrorIs(t, err, os.ErrNotExist)
		}}
		code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.Zero(t, code)
		assert.Contains(t, out, tlsFailure)
		assert.True(t, h.exec.Invoked("sh"))
		assert.True(t, h.ran("apt-mark", "hold", "alpamon"))
		assert.True(t, h.ran("apt-mark", "unhold", "alpamon"))
	})
	t.Run("hold record cannot be written", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		release, err := h.handler.holdAlpamon(t.Context(), func(updater.PackageHoldState) error {
			return errors.New("read-only state")
		})
		require.Error(t, err)
		require.NotNil(t, release)
		assert.True(t, h.ran("apt-mark", "hold", "alpamon"))
		require.NoError(t, release(t.Context()))
		assert.True(t, h.ran("apt-mark", "unhold", "alpamon"))
	})
	t.Run("hold list temporarily unavailable", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		h.handler.Executor = &updateRecorder{MockCommandExecutor: h.exec, failFirstQuery: true}
		code, _, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.Zero(t, code)
		assert.True(t, h.ran("apt-mark", "hold", "alpamon"))
		assert.True(t, h.exec.Invoked("sh"))
		assert.True(t, h.ran("apt-mark", "unhold", "alpamon"))
	})
	t.Run("unknown ownership never authorizes unhold", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		h.exec.SetResult("apt-mark showhold", 1, "", errors.New("cannot list holds"))
		code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.Zero(t, code)
		assert.True(t, h.ran("apt-mark", "hold", "alpamon"))
		assert.True(t, h.exec.Invoked("sh"))
		assert.False(t, h.ran("apt-mark", "unhold", "alpamon"))
		assert.Contains(t, out, "ownership is unknown")
		assert.Contains(t, out, updater.PackageHoldPath())
	})
	t.Run("an update without a record owns the hold", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		release, err := h.handler.holdAlpamon(t.Context(), skipHoldRecord)
		require.NoError(t, err)
		require.NotNil(t, release)
		h.exec.SetResult("apt-mark showhold", 0, "alpamon", nil)
		var releaseErr error
		h.handler.Executor = &updateRecorder{MockCommandExecutor: h.exec, duringUpdate: func() {
			releaseErr = release(t.Context())
		}}
		code, _, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.Zero(t, code)
		assert.ErrorIs(t, releaseErr, updater.ErrPackageHoldBusy)
		assert.False(t, h.ran("apt-mark", "unhold", "alpamon"))
		require.NoError(t, release(t.Context()))
	})
	t.Run("release in progress", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgApt)
			upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
			unlock, err := updater.LockPackageRelease()
			require.NoError(t, err)
			done := make(chan error, 1)
			go func() {
				_, _, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
				done <- err
			}()
			synctest.Wait()
			assert.Empty(t, done, "the transaction must wait for the release to finish")
			unlock()
			require.NoError(t, <-done)
			assert.True(t, h.ran("apt-mark", "hold", "alpamon"))
			assert.True(t, h.ran("apt-mark", "unhold", "alpamon"))
		})
	})
	t.Run("unconfirmed hold with verified routes", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		cert, ca := testutil.LoopbackCertificate(t)
		srv := testutil.NewUnstartedProbeServer(http.NotFoundHandler())
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		srv.StartTLS()
		defer srv.Close()
		upgradeConfig(t, srv.URL, "ca_cert = "+ca)
		require.NoError(t, updater.SetPackageHold(updater.HoldStarted))
		h.exec.SetResult("apt-mark showhold", 0, "alpamon", nil)
		code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.Zero(t, code)
		assert.True(t, h.exec.Invoked("sh"))
		assert.False(t, h.exec.Invoked("apt-mark"))
		assert.NotContains(t, out, updater.PackageHoldPath())
		state, err := updater.PackageHold()
		require.NoError(t, err)
		assert.Equal(t, updater.HoldStarted, state)
		assert.NotContains(t, out, tlsFailure)
	})
	for _, manager := range []string{utils.PkgApt, utils.PkgYum, utils.PkgBrew, utils.PkgZypper} {
		t.Run("unreadable state/"+manager, func(t *testing.T) {
			h := newPinnedHarness(t, manager)
			upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
			require.NoError(t, os.WriteFile(updater.PackageHoldPath(), []byte("invalid"), 0600))
			h.exec.SetResult("apt-mark showhold", 0, "alpamon", nil)
			h.exec.SetResult("zypper --non-interactive locks", 0, "2 | alpamon | package | (any)", nil)
			h.exec.SetResult("brew list --pinned", 0, "alpamon", nil)
			code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
			require.NoError(t, err)
			assert.Zero(t, code)
			assert.Contains(t, out, "read")
			assert.Contains(t, out, updater.PackageHoldPath())
			switch manager {
			case utils.PkgYum:
				assert.True(t, h.ran("sh", "-c", "yum update -y --exclude=alpamon"))
			case utils.PkgBrew:
				assert.True(t, h.ran("sh", "-c", "brew upgrade"))
				assert.False(t, h.ran("brew", "unpin", "alpamon"))
			default:
				assert.True(t, h.exec.Invoked("sh"))
			}
			data, err := os.ReadFile(updater.PackageHoldPath())
			require.NoError(t, err)
			assert.Equal(t, "invalid", string(data))
		})
	}
	for _, interrupted := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(interrupted.Error(), func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgApt)
			release, err := h.handler.holdAlpamon(t.Context(), updater.SetPackageHold)
			require.NoError(t, err)
			require.NotNil(t, release)
			h.exec.SetResult("apt-mark unhold alpamon", 1, "", interrupted)
			require.ErrorIs(t, release(t.Context()), interrupted)
			state, err := updater.PackageHold()
			require.NoError(t, err)
			assert.Equal(t, updater.HoldStarted, state)
		})
	}
	t.Run("existing hold protects OS patching after failed recovery", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		require.NoError(t, updater.SetPackageHold(updater.HoldConfirmed))
		h.exec.SetResult("apt-mark showhold", 0, "alpamon", nil)
		h.exec.SetResult("apt-mark unhold alpamon", 1, "", errors.New("still locked"))
		code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.Zero(t, code)
		assert.True(t, h.exec.Invoked("sh"))
		assert.Contains(t, out, tlsFailure)
		assert.Contains(t, out, "system-update.hold")
		state, err := updater.PackageHold()
		require.NoError(t, err)
		assert.Equal(t, updater.HoldConfirmed, state)
	})
	t.Run("another update still owns the hold", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		unlock, err := updater.LockPackageHold()
		require.NoError(t, err)
		defer unlock()
		release, err := h.handler.holdAlpamon(t.Context(), updater.SetPackageHold)
		require.NoError(t, err)
		require.NotNil(t, release)
		h.exec.SetResult("apt-mark showhold", 0, "alpamon", nil)
		var releaseErr error
		h.handler.Executor = &updateRecorder{MockCommandExecutor: h.exec, duringUpdate: func() {
			releaseErr = release(t.Context())
		}}
		code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.Zero(t, code)
		assert.Contains(t, out, "system update is running")
		assert.Contains(t, out, updater.PackageHoldPath())
		assert.Error(t, releaseErr)
		assert.False(t, h.ran("apt-mark", "unhold", "alpamon"))
		assert.True(t, h.exec.Invoked("sh"))
		require.NoError(t, release(t.Context()))
	})
	t.Run("OS patching recovers a previous hold", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		release, err := h.handler.holdAlpamon(t.Context(), updater.SetPackageHold)
		require.NoError(t, err)
		require.NotNil(t, release)
		h.exec.SetResult("apt-mark showhold", 0, "alpamon", nil)
		code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.Zero(t, code)
		assert.Contains(t, out, tlsFailure)
		assert.True(t, h.ran("apt-mark", "unhold", "alpamon"))
		assert.True(t, h.exec.Invoked("sh"))
	})
	t.Run("only the original scoped lock remains", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgZypper)
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		h.exec.SetResult("zypper --non-interactive locks", 0, "1 | alpamon | package | old-repo", nil)
		release, err := h.handler.holdAlpamon(t.Context(), updater.SetPackageHold)
		require.NoError(t, err)
		require.NotNil(t, release)
		code, _, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.Zero(t, code)
		assert.False(t, h.ran("zypper", "--non-interactive", "rl", "1"))
		assert.False(t, h.ran("zypper", "--non-interactive", "rl", "alpamon"))
	})
	t.Run("interrupted acquisition has no confirmed owner", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
		h.handler.Executor = &interruptedHold{MockCommandExecutor: h.exec}
		require.PanicsWithValue(t, "exit", func() { _, _ = h.handler.holdAlpamon(t.Context(), updater.SetPackageHold) })
		h.handler.Executor = h.exec
		h.exec.SetResult("apt-mark showhold", 0, "alpamon", nil)
		_, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
		require.NoError(t, err)
		assert.True(t, h.exec.Invoked("sh"))
		assert.Contains(t, out, "Check the Alpamon package hold")
		assert.Contains(t, out, filepath.Join(filepath.Dir(updater.MarkerPath()), "system-update.hold"))
		assert.Contains(t, out, "then retry")
		assert.False(t, h.ran("apt-mark", "unhold", "alpamon"))
	})
	for _, tc := range []struct{ manager, query, held, release string }{
		{utils.PkgApt, "apt-mark showhold", "alpamon", "apt-mark unhold alpamon"},
		{utils.PkgBrew, "brew list --pinned", "alpamon", "brew unpin alpamon"},
		{utils.PkgZypper, "zypper --non-interactive locks", "1 | alpamon | package | (any)", "zypper --non-interactive rl 1"},
	} {
		t.Run(tc.manager, func(t *testing.T) {
			h := newPinnedHarness(t, tc.manager)
			h.versions.LatestVersion = "v2.4.0"
			upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing")
			h.exec.SetResult("brew list --formula -1", 0, "alpamon\n", nil)
			// Simulate an exit after hold acquisition, before the deferred release.
			release, err := h.handler.holdAlpamon(t.Context(), updater.SetPackageHold)
			require.NoError(t, err)
			require.NotNil(t, release)
			h.exec.SetResult(tc.query, 0, tc.held, nil)
			h.exec.SetResult(tc.release, 1, "", errors.New("still locked"))
			code, out, err := h.handler.Execute(t.Context(), common.Update.String(), &common.CommandArgs{})
			require.NoError(t, err)
			assert.Zero(t, code)
			assert.Contains(t, out, "temporary Alpamon package hold")
			assert.True(t, h.exec.Invoked("sh"))
			// The lock clears on its own. Recovery retries the release.
			h.exec.SetResult(tc.release, 0, "", nil)
			before := len(h.exec.GetExecutedCommands())
			require.NoError(t, h.handler.recoverPackageHold(t.Context()))
			retry := h.exec.GetExecutedCommands()[before:]
			require.Len(t, retry, 2)
			assert.Equal(t, tc.release, strings.Join(append([]string{retry[1].Name}, retry[1].Args...), " "))
			state, err := updater.PackageHold()
			require.NoError(t, err)
			assert.Equal(t, updater.NoPackageHold, state)
			// A subsequent administrator hold is independent.
			h.exec.SetResult(tc.query, 0, tc.held, nil)
			h.exec.SetResult(tc.release, 1, "", errors.New("must not run"))
			before = len(h.exec.GetExecutedCommands())
			require.NoError(t, h.handler.recoverPackageHold(t.Context()))
			assert.Empty(t, h.exec.GetExecutedCommands()[before:])
		})
	}
}

func TestUpgradeRecoversPackageHold(t *testing.T) {
	for _, manager := range []string{utils.PkgYum, utils.PkgNone} {
		t.Run("no temporary holds/"+manager, func(t *testing.T) {
			h := newPinnedHarness(t, manager)
			require.NoError(t, os.WriteFile(updater.PackageHoldPath(), []byte("invalid"), 0600))
			require.NoError(t, h.handler.recoverPackageHold(t.Context()))
			assert.Empty(t, h.exec.GetExecutedCommands())
		})
	}
	t.Run("no record needs no lock", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		unlock, err := updater.LockPackageHold()
		require.NoError(t, err)
		defer unlock()
		require.NoError(t, h.handler.recoverPackageHold(t.Context()))
		assert.Empty(t, h.exec.GetExecutedCommands())
	})
	t.Run("lock error without a package hold", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows uses an in-process lock without a lock file.")
		}
		h := newPinnedHarness(t, utils.PkgApt)
		require.NoError(t, updater.SetPackageHold(updater.HoldConfirmed))
		require.NoError(t, os.Mkdir(updater.PackageHoldPath()+".lock", 0700))
		h.exec.SetResult("apt-mark showhold", 0, "", nil)
		require.NoError(t, h.handler.recoverPackageHold(t.Context()))
		assert.True(t, h.ran("apt-mark", "showhold"))
		assert.False(t, h.ran("apt-mark", "unhold", "alpamon"))
	})
	t.Run("invalid record without hold", func(t *testing.T) {
		h := newPinnedHarness(t, utils.PkgApt)
		require.NoError(t, os.WriteFile(updater.PackageHoldPath(), []byte("invalid"), 0600))
		h.exec.SetResult("apt-mark showhold", 0, "", nil)
		require.NoError(t, h.handler.recoverPackageHold(t.Context()))
		_, err := os.Stat(updater.PackageHoldPath())
		assert.ErrorIs(t, err, os.ErrNotExist)
		assert.False(t, h.ran("apt-mark", "unhold", "alpamon"))
	})
	for _, tc := range []struct {
		name   string
		target *common.UpgradeTarget
	}{
		{"legacy", nil},
		{"pinned", &common.UpgradeTarget{TargetVersion: "2.5.0", AttemptID: "att-1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgApt)
			upgradeConfig(t, "https://127.0.0.1:1", "verify = true")
			require.NoError(t, updater.SetPackageHold(updater.HoldConfirmed))
			h.exec.SetResult("apt-mark showhold", 0, "alpamon", nil)
			h.exec.SetResult("apt-cache madison alpamon", 0, madisonOutput, nil)
			h.exec.SetResult("dpkg-query -W -f=${Version} alpamon", 0, "2.5.0", nil)
			code, out, err := h.upgrade(t, tc.target)
			require.NoError(t, err)
			assert.Zero(t, code, out)
			commands := h.exec.GetExecutedCommands()
			require.Greater(t, len(commands), 2)
			assert.Equal(t, "apt-mark", commands[1].Name)
			assert.Equal(t, []string{"unhold", "alpamon"}, commands[1].Args)
			assert.True(t, h.exec.Invoked("apt-get"))
		})
		t.Run(tc.name+" busy", func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgApt)
			upgradeConfig(t, "https://127.0.0.1:1", "verify = true")
			unlock, err := updater.LockPackageHold()
			require.NoError(t, err)
			defer unlock()
			require.NoError(t, updater.SetPackageHold(updater.HoldConfirmed))
			code, out, err := h.upgrade(t, tc.target)
			require.Error(t, err)
			assert.NotZero(t, code)
			assert.Contains(t, out, "a system update is running; retry after it finishes")
			assert.NotContains(t, out, "Could not release")
			assert.Empty(t, h.exec.GetExecutedCommands())
			if tc.target != nil {
				assert.Contains(t, h.lastReport(t).Detail, "a system update is running; retry after it finishes")
			}
		})
		t.Run(tc.name+" uncertain owner", func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgApt)
			upgradeConfig(t, "https://127.0.0.1:1", "verify = true")
			require.NoError(t, updater.SetPackageHold(updater.HoldStarted))
			h.exec.SetResult("apt-mark showhold", 0, "alpamon", nil)
			code, out, err := h.upgrade(t, tc.target)
			require.Error(t, err)
			assert.NotZero(t, code)
			assert.Contains(t, out, "system-update.hold")
			assert.False(t, h.exec.Invoked("apt-get"))
			assert.False(t, h.ran("apt-mark", "unhold", "alpamon"))
			if tc.target != nil {
				assert.Equal(t, updater.OutcomeFailed, h.lastReport(t).Outcome)
			}
		})
	}
}

func TestInterruptedReleasePreservesLaterHold(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	release, err := h.handler.holdAlpamon(t.Context(), updater.SetPackageHold)
	require.NoError(t, err)
	require.NotNil(t, release)
	h.handler.Executor = &interruptedHold{MockCommandExecutor: h.exec}
	require.PanicsWithValue(t, "exit", func() { _ = release(t.Context()) })
	h.handler.Executor = h.exec
	h.exec.SetResult("apt-mark showhold", 0, "alpamon", nil)
	require.NoError(t, h.handler.recoverPackageHold(t.Context()))
	assert.False(t, h.ran("apt-mark", "unhold", "alpamon"))
}

type interruptedHold struct{ *common.MockCommandExecutor }

func (e *interruptedHold) RunAsUser(ctx context.Context, user, name string, args ...string) (int, string, error) {
	if name == "apt-mark" && (args[0] == "hold" || args[0] == "unhold") {
		panic("exit")
	}
	return e.MockCommandExecutor.RunAsUser(ctx, user, name, args...)
}

type updateRecorder struct {
	*common.MockCommandExecutor
	failFirstQuery bool
	duringUpdate   func()
	fail           bool
	locks          string
	cancel         context.CancelFunc
	interruptHold  context.CancelFunc
	cleanupActive  bool
	latchAvailable bool
}

func (e *updateRecorder) RunAsUser(ctx context.Context, user, name string, args ...string) (int, string, error) {
	code, out, err := e.MockCommandExecutor.RunAsUser(ctx, user, name, args...)
	if e.failFirstQuery && name == "apt-mark" && args[0] == "showhold" {
		e.failFirstQuery = false
		return 1, "", errors.New("package manager busy")
	}
	if e.duringUpdate != nil && name == "sh" {
		e.duringUpdate()
	}
	if name == "sh" && updater.AcquireUpgradeLatch() {
		e.latchAvailable = true
		updater.ReleaseSelfUpdateLatch()
	}
	if e.interruptHold != nil && name == "apt-mark" && args[0] == "hold" {
		e.SetResult("apt-mark showhold", 0, "alpamon\n", nil)
		e.interruptHold()
		return 1, "", ctx.Err()
	}
	if e.locks != "" && name == "zypper" && args[1] == "al" {
		e.SetResult("zypper --non-interactive locks", 0, e.locks, nil)
	}
	if e.cancel != nil && name == "sh" {
		e.cancel()
		return 1, "canceled", ctx.Err()
	}
	if name == "apt-mark" && args[0] == "unhold" {
		e.cleanupActive = ctx.Err() == nil
	}
	if e.fail && name == "sh" {
		return 1, "update failed", errors.New("update failed")
	}
	return code, out, err
}

func TestPAMUpdateNotice(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	h.versions.LatestVersion = "v2.4.0"
	h.versions.PamVersion = "2.1.0"
	cert, ca := testutil.LoopbackCertificate(t)
	var checked atomic.Bool
	srv := testutil.NewUnstartedProbeServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if updater.AcquireUpgradeLatch() {
			checked.Store(true)
			updater.ReleaseSelfUpdateLatch()
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	upgradeConfig(t, srv.URL, "ca_cert = "+ca)
	code, _, err := h.upgrade(t, nil)
	require.NoError(t, err)
	assert.Zero(t, code)
	assert.True(t, checked.Load())
	assert.NotNil(t, findExecutedAptInstall(h.exec))
}

func TestUpgradeTLSExplicitFalse(t *testing.T) {
	h := newPinnedHarness(t, utils.PkgApt)
	path := upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing-private-file")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	require.NoError(t, err)
	_, err = f.WriteString("\nverify = false\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	code, out, err := h.upgrade(t, nil)
	require.NoError(t, err)
	assert.Zero(t, code)
	assert.NotContains(t, out, tlsFailure)
	assert.NotNil(t, findExecutedAptInstall(h.exec))
}
