package transferio

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSyncWithProgress(t *testing.T) {
	failed := errors.New("disk failed")
	for _, tc := range []struct {
		name  string
		takes time.Duration
		beats int
	}{
		{"fast", time.Second, 0},
		{"slow", 101 * time.Second, 20},
		{"stalled", time.Hour, 119},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				beats := 0
				err := SyncWithProgress(func() error { time.Sleep(tc.takes); return failed }, func(n int) { beats += n })
				require.ErrorIs(t, err, failed)
				assert.Equal(t, tc.beats, beats)
			})
		})
	}
	require.ErrorIs(t, SyncWithProgress(func() error { return failed }, nil), failed)
}
