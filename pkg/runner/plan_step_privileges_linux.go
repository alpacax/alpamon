package runner

import (
	"bytes"
	"os"

	"golang.org/x/sys/unix"
)

func platformPlanStepPrivileges() bool {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var capabilities [2]unix.CapUserData
	if unix.Capget(&header, &capabilities[0]) != nil {
		return false
	}
	groups, err := os.ReadFile("/proc/self/setgroups")
	return err == nil && effectivePlanStepPrivileges(capabilities[0].Effective, bytes.Equal(bytes.TrimSpace(groups), []byte("allow")))
}

func effectivePlanStepPrivileges(mask uint32, groupsAllowed bool) bool {
	const required = 1<<unix.CAP_SETUID | 1<<unix.CAP_SETGID
	return groupsAllowed && mask&required == required
}
