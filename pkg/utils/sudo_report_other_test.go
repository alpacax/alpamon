//go:build !linux

package utils

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSudoReportOmittedOffLinux(t *testing.T) {
	assert.Nil(t, GetSudoReport())
}
