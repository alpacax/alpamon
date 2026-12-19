//go:build !linux

package runner

import "runtime"

func platformPlanStepPrivileges() bool { return runtime.GOOS != "windows" }
