package extract

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractWorkerArguments(t *testing.T) {
	for _, tc := range []struct {
		args      []string
		overwrite bool
	}{
		{[]string{"src", "dst"}, false},
		{[]string{"src", "dst", "false"}, false},
		{[]string{"src", "dst", "true"}, true},
	} {
		require.NoError(t, ExtractCmd.ValidateArgs(tc.args))
		assert.Equal(t, tc.overwrite, allowOverwrite(tc.args))
	}
	for _, args := range [][]string{{"src"}, {"src", "dst", "unknown"}, {"src", "dst", "true", "false"}} {
		assert.Error(t, ExtractCmd.ValidateArgs(args))
	}
}
