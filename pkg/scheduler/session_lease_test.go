package scheduler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func useLease(t *testing.T, protected bool) *agentlease.Lease {
	t.Helper()
	previous := agentlease.Agent
	t.Cleanup(func() { agentlease.Agent = previous })
	agentlease.Agent = &agentlease.Lease{}
	if protected {
		agentlease.Agent.Protect()
	}
	return agentlease.Agent
}

func TestSessionCarriesTheLeaseOnlyToTheServer(t *testing.T) {
	hits := make(chan http.Header, 8)
	record := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { hits <- r.Header.Clone() })
	other := httptest.NewServer(record)
	t.Cleanup(other.Close)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/away" {
			http.Redirect(w, r, other.URL, http.StatusFound)
			return
		}
		record(w, r)
	}))
	t.Cleanup(server.Close)
	previous := config.GlobalSettings
	t.Cleanup(func() { config.GlobalSettings = previous })
	config.GlobalSettings = config.Settings{ServerURL: server.URL, ID: "agent-id", Key: "agent-key"}
	session := InitSession()

	requests := map[string]func() error{
		"get":  func() error { _, _, err := session.Get("/here", 5*time.Second); return err },
		"post": func() error { _, _, err := session.Post("/here", map[string]int{"a": 1}, 5*time.Second); return err },
		"upload": func() error {
			_, _, err := session.MultipartRequest(t.Context(), "/here", strings.NewReader("x"), "text/plain", 1)
			return err
		},
		"get away": func() error { _, _, err := session.Get("/away", 5*time.Second); return err },
		"upload away": func() error {
			_, _, err := session.MultipartRequest(t.Context(), "/away", strings.NewReader("x"), "text/plain", 1)
			return err
		},
		"upload elsewhere": func() error {
			_, _, err := session.MultipartRequest(t.Context(), other.URL, strings.NewReader("x"), "text/plain", 1)
			return err
		},
	}
	for name, send := range requests {
		t.Run(name, func(t *testing.T) {
			useLease(t, false)
			require.NoError(t, send())
			released := <-hits
			for field := range released {
				assert.False(t, strings.HasPrefix(field, "Alpacon-"), "an unprotected agent sent %s", field)
			}

			useLease(t, true).Install("vector", "id.secret", "1", agentlease.Now().Add(time.Minute))
			require.NoError(t, send())
			protected := <-hits
			if name == "get" || name == "post" || name == "upload" {
				assert.Equal(t, []string{"vector"}, protected[agentlease.FingerprintHeader])
				assert.Equal(t, []string{"id.secret"}, protected[agentlease.LeaseHeader])
				agentlease.Strip(protected)
			}
			assert.Equal(t, released, protected, "nothing else may differ")
		})
	}
}

func TestAnUploadUsesTheLeaseOfItsCommand(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(server.Close)
	previous := config.GlobalSettings
	t.Cleanup(func() { config.GlobalSettings = previous })
	config.GlobalSettings = config.Settings{ServerURL: server.URL, ID: "agent-id", Key: "agent-key"}
	session, lease := InitSession(), useLease(t, true)
	ctx := agentlease.WithGrant(t.Context(), lease.Install("", "first", "1", agentlease.Now().Add(time.Minute)))
	upload := func() error {
		_, _, err := session.MultipartRequest(ctx, "/here", strings.NewReader("x"), "text/plain", 1)
		return err
	}
	require.NoError(t, upload())
	lease.Install("", "second", "1", agentlease.Now().Add(time.Minute))
	require.Error(t, upload())
	assert.EqualValues(t, 1, hits.Load())
}

func TestReporterKeepsItsRetriesWhileThereIsNoGrant(t *testing.T) {
	previous := config.GlobalSettings
	t.Cleanup(func() { config.GlobalSettings = previous })
	reporter, hits := newTestReporter(t, func(http.ResponseWriter, *http.Request) {})
	newRequestQueue()
	lease := useLease(t, true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		reporter.processEntry(t.Context(), PriorityEntry{
			method: http.MethodPost, url: "/report", data: json.RawMessage(`{}`), due: time.Now(), retry: 1,
		})
	}()
	select {
	case <-done:
		t.Fatal("the report did not wait for a grant")
	case <-time.After(100 * time.Millisecond):
	}
	lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
	<-done
	assert.EqualValues(t, 1, *hits)
	assert.Zero(t, queueSize())
}
