//go:build windows

package utils

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

// The editor's user data dir would be re-owned by path here, so it must stay refused until #379.
func TestChownDirRecursive_IsUnsupportedOnWindows(t *testing.T) {
	_, err := ChownDirRecursive(t.Context(), t.TempDir(), 0, 0, -1)

	assert.ErrorIs(t, err, errors.ErrUnsupported)
}
