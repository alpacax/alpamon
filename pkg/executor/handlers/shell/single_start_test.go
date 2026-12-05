package shell

import (
	"context"
	"runtime"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSingleStartShellPassesWholeChain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fixture")
	}
	mock := common.NewMockCommandExecutor(t)
	line := "printf first && printf second | printf third; printf fourth"
	mock.SetResult("/bin/sh -c "+line, 0, "fourth", nil)
	handler := NewShellHandler(mock)
	_, _, err := handler.Execute(context.Background(), common.ShellCmd.String(), &common.CommandArgs{
		Groupname: "ops", Command: line, AllowSh: true, SingleStart: true,
	})
	require.NoError(t, err)
	executions := mock.GetExecutedCommands()
	require.Len(t, executions, 1)
	assert.Equal(t, "/bin/sh", executions[0].Name)
	assert.Equal(t, []string{"-c", line}, executions[0].Args)
}

func TestSingleStartDirectDoesNotInterpretMetacharacters(t *testing.T) {
	mock := common.NewMockCommandExecutor(t)
	line := "printf literal | target > output"
	mock.SetResult(line, 0, "literal", nil)
	handler := NewShellHandler(mock)
	ctx := context.Background()
	args := &common.CommandArgs{Groupname: "ops", Command: line, SingleStart: true}
	_, _, err := handler.Execute(ctx, common.ShellCmd.String(), args)
	require.NoError(t, err)
	executions := mock.GetExecutedCommands()
	require.Len(t, executions, 1)
	assert.Equal(t, "printf", executions[0].Name)
	assert.Equal(t, []string{"literal", "|", "target", ">", "output"}, executions[0].Args)

	args.Command = "printf first && printf second"
	_, _, err = handler.Execute(ctx, common.ShellCmd.String(), args)
	assert.ErrorContains(t, err, "exactly one execution")
	assert.Len(t, mock.GetExecutedCommands(), 1)
}
