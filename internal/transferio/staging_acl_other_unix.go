//go:build !linux && !darwin && !windows

package transferio

import "os"

func checkStagingACL(*os.File) error { return nil }

func copyDestinationACL(_, _ *os.File) error { return nil }
