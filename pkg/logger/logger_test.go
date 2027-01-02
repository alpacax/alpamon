package logger

import (
	"bytes"
	"os"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestServiceOutput(t *testing.T) {
	prev, level, stderr := log.Logger, zerolog.GlobalLevel(), os.Stderr
	t.Cleanup(func() { log.Logger = prev; zerolog.SetGlobalLevel(level); os.Stderr = stderr })
	f, err := os.CreateTemp(t.TempDir(), "console")
	require.NoError(t, err)
	os.Stderr = f
	zerolog.SetGlobalLevel(zerolog.DebugLevel)
	var service bytes.Buffer
	InitLogger(&service)
	log.Info().Msg("Starting alpamon...")
	log.Debug().Msg("debug diagnostic")
	require.NoError(t, f.Close())
	got, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	lines := bytes.Split(bytes.TrimSpace(got), []byte("\n"))
	require.Len(t, lines, 2)
	assert.Contains(t, string(lines[0]), "Starting alpamon...")
	assert.Contains(t, string(lines[1]), "debug diagnostic")
	assert.Equal(t, string(lines[0])+"\n", service.String())
}
