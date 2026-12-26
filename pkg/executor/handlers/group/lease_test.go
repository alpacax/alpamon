package group

import (
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/leasetest"
	"github.com/alpacax/alpamon/v2/pkg/utils"
)

func TestTheEndOfTheConnectionStopsOnlyUnstartedCommands(t *testing.T) {
	previous := utils.PlatformLike
	t.Cleanup(func() { utils.PlatformLike = previous })
	var cases []leasetest.Case
	for _, command := range []common.CommandType{common.AddGroup, common.DelGroup} {
		for _, platform := range []string{"debian", "rhel"} {
			cases = append(cases, leasetest.Case{Name: platform, Command: command,
				Setup: func(_ *testing.T, executor *leasetest.Executor) leasetest.Run {
					utils.PlatformLike = platform
					h := NewGroupHandler(executor, nil)
					h.lookupGroup = common.AbsentGroupLookup
					return leasetest.Run{Handler: h, Args: &common.CommandArgs{Groupname: "deploy", GID: 1001}}
				}})
		}
	}
	leasetest.Check(t, NewGroupHandler(nil, nil), nil, cases)
}
