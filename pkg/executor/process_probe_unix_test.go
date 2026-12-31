//go:build !windows

package executor

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExecutor_OnlyAProcessThatIsNoProbeStartsTheCommand(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	for name, tc := range map[string]struct {
		program string
		probe   bool
		starts  bool
	}{
		"probe":                    {"/bin/sh", true, false},
		"change":                   {"/bin/sh", false, true},
		"change that cannot start": {missing, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			lease := &agentlease.Lease{}
			lease.Protect()
			grant := lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
			ctx := agentlease.WithGrant(t.Context(), grant)
			ctx = common.WithProcessLaunchCheck(ctx, func() error { return agentlease.CheckStart(ctx) })
			run := func(ctx context.Context) (int, string) {
				code, output, _ := NewExecutor().Run(ctx, tc.program, "-c", "echo ran")
				return code, output
			}
			first := ctx
			if tc.probe {
				first = agentlease.Probe(ctx)
			}
			code, output := run(first)
			require.Equal(t, tc.program != missing, code == 0, output)
			grant.End()
			for _, next := range []context.Context{ctx, agentlease.Probe(ctx)} {
				_, output = run(next)
				if tc.starts {
					assert.Equal(t, "ran\n", output)
				} else {
					assert.Contains(t, output, agentlease.ErrEnded.Error())
				}
			}
		})
	}
}
