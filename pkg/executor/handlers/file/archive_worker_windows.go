//go:build windows

package file

import (
	"context"
	"syscall"

	"github.com/alpacax/alpamon/v2/pkg/utils"
)

// createArchiveAs builds the archive in-process. Windows has no privilege
// demotion here, so the agent's own rights apply and access control rests on
// Alpacon RBAC and server-side path restrictions alone.
func createArchiveAs(ctx context.Context, destPath string, paths []string, recursive bool, _ *syscall.SysProcAttr, checkSpaceFrom int64) (utils.SkippedReport, error) {
	space, err := newArchiveSpace(destPath, checkSpaceFrom)
	if err != nil {
		return utils.SkippedReport{}, err
	}
	if err := space.Check(ctx, paths, recursive, transferProgress(ctx)); err != nil {
		return utils.SkippedReport{}, err
	}
	skipped, err := utils.CreateZipWithProgress(ctx, destPath, paths, recursive, transferProgress(ctx))
	return utils.SkippedReport{Entries: skipped, Total: len(skipped)}, err
}
