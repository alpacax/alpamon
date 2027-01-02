package runner

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/internal/testutil"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCommandRequestHandler_ReconnectAsksTheLoopInsteadOfClosing(t *testing.T) {
	s := newCloseReplyServer(t)
	conn, tracked := dialTracked(t, s.url)
	wc := &WebsocketClient{Conn: conn}

	outcome := wc.commandRequestHandler([]byte(`{"query":"reconnect","reason":"test"}`))

	require.Equal(t, outcomeReconnect, outcome)
	assert.False(t, tracked.closed.Load(), "the handler closed the connection instead of asking the loop to reconnect")
}

func TestCommandRequestHandler_QuitDoesNotAskForReconnect(t *testing.T) {
	wc := &WebsocketClient{
		RestartChan:  make(chan struct{}),
		ShutDownChan: make(chan struct{}),
	}

	outcome := wc.commandRequestHandler([]byte(`{"query":"quit","reason":"test"}`))

	assert.Equal(t, outcomeContinue, outcome)
}

func TestCommandRequestHandler_EmptyMessageSkipsParsingWithoutLogging(t *testing.T) {
	// json.Unmarshal(nil, ...) errors too, so outcomeContinue alone does not prove the
	// early return fired; only the absent warning separates it from the parse-error path.
	logs := captureLogs(t)
	wc := &WebsocketClient{}

	outcome := wc.commandRequestHandler(nil)

	assert.Equal(t, outcomeContinue, outcome)
	assert.Empty(t, logs.String(), "an empty message should return before ParseMessage ever logs")
}

func TestCommandRequestHandler_LogsOnlyAPreviewOfARejectedMessage(t *testing.T) {
	longQuery := strings.Repeat("q", 1<<20)
	badData := `{"query":"command","command":{"id":"c1","shell":"internal","data":"{\"rows\":` + strings.Repeat("9", 1<<20) + `}"}}`
	cases := []struct {
		name         string
		message      string
		wantMsg      string
		field        string // the field that carries the preview
		preview      string
		wantCutError bool // the error quotes the input, so it must be cut too
	}{
		{"not JSON", strings.Repeat("x", 1<<20), "Inappropriate message.", "preview", strings.Repeat("x", 1<<20), false},
		{"a line break that would forge a log line", "oops\n[ERROR] forged", "Inappropriate message.", "preview", "oops\n[ERROR] forged", false},
		{"command data whose overflowing number the error quotes", badData, "Failed to parse command data.", "preview", badData, true},
		{"an unknown query", `{"query":"` + longQuery + `"}`, "Not implemented query.", "query", longQuery, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wc, _ := cancelTestClient(t, &cancelTestDispatcher{}) // the command data path posts an ack first
			logs := captureLogsSync(t)
			zerolog.SetGlobalLevel(zerolog.DebugLevel)

			outcome := wc.commandRequestHandler([]byte(tc.message))

			assert.Equal(t, outcomeContinue, outcome)
			entry := warnEntry(t, logs.String())
			assert.Equal(t, tc.wantMsg, entry["message"])
			assert.NotContains(t, entry, tc.field)
			var debug map[string]any
			for line := range strings.Lines(logs.String()) {
				var event map[string]any
				require.NoError(t, json.Unmarshal([]byte(line), &event))
				if event["level"] == "debug" && event[tc.field] != nil {
					debug = event
				}
			}
			assert.Equal(t, protocol.Preview(tc.preview), debug[tc.field])
			assert.EqualValues(t, len(tc.message), entry["size"])
			if tc.wantCutError {
				require.IsType(t, "", entry["error"])
				assert.NotContains(t, entry["error"], "999999")
				assert.LessOrEqual(t, len(entry["error"].(string)), protocol.PreviewBytes+len("..."), "the error quoted the message whole")
			}
			assert.Less(t, len(logs.String()), 4*protocol.PreviewBytes, "the log carried more than the previews")
		})
	}
}

func TestCommandRequestHandler_LogsOnlyAPreviewOfTheReason(t *testing.T) {
	reason := "oops\n[ERROR] forged" + strings.Repeat("r", 1<<20)
	for _, query := range []string{"quit", "reconnect"} {
		t.Run(query, func(t *testing.T) {
			wc := &WebsocketClient{ShutDownChan: make(chan struct{})} // quit closes it
			logs := captureLogsSync(t)
			zerolog.SetGlobalLevel(zerolog.DebugLevel)
			msg, err := json.Marshal(map[string]string{"query": query, "reason": reason})
			require.NoError(t, err)

			wc.commandRequestHandler(msg)

			lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
			require.Len(t, lines, 1, "a line break in the reason started a new log line")
			var entry map[string]any
			require.NoError(t, json.Unmarshal([]byte(lines[0]), &entry))
			assert.Equal(t, protocol.Preview(reason), entry["reason"])
			assert.Less(t, len(logs.String()), 4*protocol.PreviewBytes, "the log carried the reason whole")
		})
	}
}

// warnEntry decodes the one warn-level line in logs.
func warnEntry(t *testing.T, logs string) map[string]any {
	t.Helper()
	var warns []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var entry map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		if entry["level"] == "warn" {
			warns = append(warns, entry)
		}
	}
	require.Len(t, warns, 1)
	return warns[0]
}

func TestCloseAndReconnect_DoesNotReconnectAfterContextCancel(t *testing.T) {
	// gracefulShutdown cancels the root context before it calls Close.
	s := newCloseReplyServer(t)
	conn, _ := dialTracked(t, s.url)
	wc := &WebsocketClient{Conn: conn}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := wc.CloseAndReconnect(ctx)

	require.ErrorIs(t, err, context.Canceled)
	assert.Same(t, conn, wc.conn(), "CloseAndReconnect dialled a new connection after the context was cancelled")
}

func TestCloseAndReconnectOnRequest_FirstRequestIsNotDelayed(t *testing.T) {
	s := newCloseReplyServer(t)
	conn, _ := dialTracked(t, s.url)
	wc := &WebsocketClient{Conn: conn, connectBackoff: newAuthBackoff(minConnectInterval, maxConnectInterval)}

	original := config.GlobalSettings.WSPath
	config.GlobalSettings.WSPath = s.url
	t.Cleanup(func() { config.GlobalSettings.WSPath = original })

	start := time.Now()
	err := wc.CloseAndReconnectOnRequest(context.Background())
	elapsed := time.Since(start)

	require.NoError(t, err)
	assert.Less(t, elapsed, peerReconnectMinInterval, "the first peer-requested reconnect waited as if it were not the first")
	assert.False(t, wc.lastPeerReconnect.IsZero(), "lastPeerReconnect was not recorded")
}

func TestCloseAndReconnectOnRequest_SecondRequestRightAfterWaits(t *testing.T) {
	s := newCloseReplyServer(t)
	conn, tracked := dialTracked(t, s.url)
	// connectBackoff is set so a regression that skips the wait fails on the assertion below
	// instead of panicking inside Connect and taking the whole package down with it.
	wc := &WebsocketClient{Conn: conn, lastPeerReconnect: time.Now(), connectBackoff: newAuthBackoff(minConnectInterval, maxConnectInterval)}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	err := wc.CloseAndReconnectOnRequest(ctx)

	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.False(t, tracked.closed.Load(), "the second request dialled instead of waiting")
}

func TestRunForever_PacesRepeatedPeerReconnectRequests(t *testing.T) {
	// Shrunk so the test does not wait out real pacing.
	origInterval := peerReconnectMinInterval
	peerReconnectMinInterval = 200 * time.Millisecond
	t.Cleanup(func() { peerReconnectMinInterval = origInterval })

	s := testutil.NewReconnectPeerServer(t)
	origWSPath := config.GlobalSettings.WSPath
	config.GlobalSettings.WSPath = s.URL
	t.Cleanup(func() { config.GlobalSettings.WSPath = origWSPath })

	wc := &WebsocketClient{connectBackoff: newAuthBackoff(minConnectInterval, maxConnectInterval)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		wc.RunForever(ctx)
	}()

	require.Eventually(t, func() bool {
		return len(s.Connections()) >= 3
	}, 5*time.Second, 10*time.Millisecond, "the read loop did not reconnect at least three times")

	cancel()
	<-done

	// The first peer-requested reconnect is never paced, so the gap to measure is the one after it.
	// An unpaced gap falls under 1% of the interval, so a half-interval margin still fails on a regression.
	closes := s.Closes()
	require.GreaterOrEqual(t, len(closes), 2, "expected at least two close frames from paced reconnects")
	margin := peerReconnectMinInterval / 2
	gap := closes[1].Sub(closes[0])
	require.GreaterOrEqual(t, gap, peerReconnectMinInterval-margin, "the second reconnect came in under peerReconnectMinInterval after the first")
}
