package system

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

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
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		{"system update with unknown version", common.Update, ""},
		{"system update with current agent", common.Update, "v2.4.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newPinnedHarness(t, utils.PkgApt)
			h.versions.LatestVersion = tc.latest
			path := upgradeConfig(t, "https://127.0.0.1:1", "ca_cert = missing-private-file")
			code, out, err := h.handler.Execute(t.Context(), tc.cmd.String(), &common.CommandArgs{})
			if tc.latest == "v2.4.0" {
				require.NoError(t, err)
				assert.Zero(t, code)
				assert.True(t, h.exec.Invoked("sh"))
				result, notice, _ := strings.Cut(out, "\n")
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
