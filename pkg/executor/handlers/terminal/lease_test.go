package terminal

import (
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/leasetest"
)

func TestTheEndOfTheConnectionStopsOnlyUnstartedCommands(t *testing.T) {
	const atOnce = "acts on an open terminal without a process or a wait"
	leasetest.Check(t, NewTerminalHandler(nil, nil, nil), map[common.CommandType]string{
		common.OpenPty:    "starts no process here: TestAConnectionOpensUnderTheGrantThatDeliveredIt and TestAShellDoesNotStartWhenItsConnectionEndedMeanwhile",
		common.OpenFtp:    "starts its worker without the executor: TestTheFtpWorkerStartsOnlyUnderTheGrantThatDeliveredIt",
		common.ResizePty:  atOnce,
		common.RefreshPty: atOnce,
	}, nil)
}
