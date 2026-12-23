//go:build !windows

package shell

import (
	"os"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/leasetest"
	"github.com/stretchr/testify/require"
)

func TestTheEndOfTheConnectionStopsOnlyUnstartedCommands(t *testing.T) {
	line := func(name string, command common.CommandType, args common.CommandArgs) leasetest.Case {
		return leasetest.Case{Name: name, Command: command, Setup: func(t *testing.T, executor *leasetest.Executor) leasetest.Run {
			args := args
			args.Groupname = "root"
			if command == common.ExecFile {
				file, err := os.Open(os.DevNull)
				require.NoError(t, err)
				t.Cleanup(func() { _ = file.Close() })
				args.VerifiedFile, args.ExecArgs = file, []string{"verified"}
			}
			return leasetest.Run{Handler: NewShellHandler(executor), Args: &args}
		}}
	}
	leasetest.Check(t, NewShellHandler(nil), nil, []leasetest.Case{
		line("in a shell", common.ShellCmd, common.CommandArgs{Command: "id", AllowSh: true}),
		line("in steps", common.ShellCmd, common.CommandArgs{Command: "id && touch file ; rm file"}),
		line("in steps", common.Exec, common.CommandArgs{Command: "id && touch file ; rm file"}),
		line("a verified file", common.ExecFile, common.CommandArgs{}),
	})
}
