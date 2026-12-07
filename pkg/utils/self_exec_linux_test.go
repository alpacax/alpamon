package utils

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSelfExecPath(t *testing.T) {
	path, err := SelfExecPath()
	require.NoError(t, err)
	assert.Equal(t, "/proc/self/exe", path)
}
