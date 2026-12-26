package tunnel

import (
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/leasetest"
)

func TestTheEndOfTheConnectionStopsOnlyUnstartedCommands(t *testing.T) {
	leasetest.Check(t, NewTunnelHandler(nil), map[common.CommandType]string{
		common.OpenTunnel:  "starts no process here: TestAConnectionOpensUnderTheGrantThatDeliveredIt",
		common.CloseTunnel: "closes an open tunnel without a process or a wait",
	}, nil)
}
