package runner_test

import (
	"context"
	"strings"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/executor"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/runner"
)

func TestPlanStepExpiryDuringProcessSetup(t *testing.T) {
	runner.CheckPlanStepExpiryDuringProcessSetup(t, func(ctx context.Context, args *common.CommandArgs, onStart func(int)) (int, string, error) {
		return executor.NewExecutor().Execute(ctx, executor.CommandOptions{
			CommandID: args.CommandID,
			Args:      strings.Fields(args.Command),
			PIDHook:   onStart,
		})
	})
}
