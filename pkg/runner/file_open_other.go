//go:build windows

package runner

import (
	"context"
	"io"
)

func copyFileEntrypointAs(context.Context, io.Writer, string, string, string) error {
	return errSealUnavailable
}
