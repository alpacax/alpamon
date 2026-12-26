package runner

import (
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/protocol"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/stretchr/testify/assert"
)

func TestCommandSafetyTimeout(t *testing.T) {
	previous := config.GlobalSettings
	t.Cleanup(func() { config.GlobalSettings = previous })
	parts := protocol.CommandData{Multipart: common.Multipart{InParts: true}}
	for _, tc := range []struct {
		name       string
		configured int
		shell      string
		line       string
		data       protocol.CommandData
		want       time.Duration
	}{
		{"default", 3600, "internal", "upload", protocol.CommandData{}, time.Hour},
		{"raised above the shell limit", 60, "system", "ls", protocol.CommandData{}, 35 * time.Minute},
		{"disabled", 0, "internal", "upload", protocol.CommandData{}, 0},
		{"upload in parts", 3600, "internal", "upload", parts, 0},
		{"download in parts", 3600, "internal", "download", parts, 0},
		{"one of several files in parts", 3600, "internal", "download", protocol.CommandData{Files: []protocol.File{{}, {Multipart: parts.Multipart}}}, 0},
		{"another command", 3600, "internal", "upgrade", parts, time.Hour},
		{"a shell command named like a transfer", 3600, "system", "upload", parts, time.Hour},
		{"empty line", 3600, "internal", "", parts, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.GlobalSettings.PoolDefaultTimeout = tc.configured
			assert.Equal(t, tc.want, commandSafetyTimeout(protocol.Command{Shell: tc.shell, Line: tc.line}, tc.data))
		})
	}
}
