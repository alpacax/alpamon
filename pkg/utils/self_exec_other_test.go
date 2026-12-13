//go:build !linux

package utils

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSelfExecPath(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)
	path, err := SelfExecPath()
	require.NoError(t, err)
	assert.Equal(t, executable, path)
}
