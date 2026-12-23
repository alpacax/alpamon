package info

import (
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/leasetest"
)

func TestTheEndOfTheConnectionStopsOnlyUnstartedCommands(t *testing.T) {
	const reads = "reads or reports, and changes nothing on the server"
	leasetest.Check(t, NewInfoHandler(nil), map[common.CommandType]string{
		common.Ping: reads, common.Help: reads, common.Commit: reads, common.Sync: reads,
	}, nil)
}
