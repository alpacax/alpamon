//go:build !linux

package commandgroup

import (
	"context"
	"os/exec"
)

func Path(int) string                                               { return "" }
func SessionPath(int) string                                        { return "" }
func Owner(string) string                                           { return "" }
func Prepare(ctx context.Context) (context.Context, string, func()) { return ctx, "", func() {} }
func Configure(context.Context, *exec.Cmd)                          {}

func Unsupported(*exec.Cmd, error) bool { return false }

func CleanupEmpty() {}
