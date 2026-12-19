//go:build !windows

package executor

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/shell"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSingleStartPassesLiteralArgvToExecutor(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)
	line := executable + " -test.run=^TestLiteralArgvChild$ -- $HOME ${HOME} $TEST_LITERAL_ARGV_CHILD | >"
	handler := shell.NewShellHandler(NewExecutor())
	code, output, err := handler.Execute(context.Background(), common.ShellCmd.String(), &common.CommandArgs{
		Command: line, Groupname: "root", SingleStart: true,
		Env: map[string]string{"TEST_LITERAL_ARGV_CHILD": "1"},
	})
	require.NoError(t, err)
	require.Zero(t, code, "%s", output)
	var argv []string
	require.NoError(t, json.Unmarshal([]byte(output), &argv))
	assert.Equal(t, strings.Fields(line), argv)
}

func TestLiteralArgvChild(t *testing.T) {
	if os.Getenv("TEST_LITERAL_ARGV_CHILD") != "1" {
		return
	}
	require.NoError(t, json.NewEncoder(os.Stdout).Encode(os.Args))
	os.Exit(0)
}
