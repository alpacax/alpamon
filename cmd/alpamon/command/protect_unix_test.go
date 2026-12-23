//go:build !windows

package command

import (
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every open of a named pipe gets the next content, as when the file is replaced
// meanwhile.
func TestAHandoffReadsTheConfigurationOnce(t *testing.T) {
	const otherURL = "https://other.example.com"
	source := uuid.NewString()
	for name, reads := range map[string][2]string{
		"to this server":    {testConf(otherURL, source), testConf(testURL, source)},
		"to another server": {testConf(testURL, source), testConf(otherURL, source)},
	} {
		t.Run(name, func(t *testing.T) {
			store, settings := protectFixture(t, source)
			bindServer(t, store, source)
			secret := handOff(t, store, source, source)
			handoff, _, err := store.PendingHandoff(t.Context(), source)
			require.NoError(t, err)
			path := settings.ConfigPath
			require.NoError(t, os.Remove(path))
			require.NoError(t, syscall.Mkfifo(path, 0o600))
			require.NoError(t, os.Link(path, path+".pipe"))
			served := make(chan struct{})
			go func() {
				defer close(served)
				for _, content := range reads {
					pipe, err := os.OpenFile(path+".pipe", os.O_WRONLY, 0)
					if err != nil {
						return
					}
					_, _ = pipe.WriteString(content)
					_ = pipe.Close()
					time.Sleep(100 * time.Millisecond) // the reader sees the end first
				}
			}()
			err = adopt(t.Context(), store, *settings, handoff)
			if reads[0] == testConf(testURL, source) {
				require.NoError(t, err)
				body, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Contains(t, string(body), testURL)
				assert.True(t, strings.Contains(string(body), secret))
			} else {
				require.Error(t, err)
				info, err := os.Stat(path)
				require.NoError(t, err)
				assert.NotZero(t, info.Mode()&os.ModeNamedPipe, "another server's configuration was replaced")
			}
			// Release the writer that waits for a second read.
			drain, err := os.OpenFile(path+".pipe", os.O_RDWR, 0)
			require.NoError(t, err)
			defer func() { _ = drain.Close() }()
			<-served
		})
	}
}
