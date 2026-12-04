package commandgroup

import "strings"

const prefix = "alpamon-command-"

// ContainsCommandGroup checks a kernel cgroup path including nested worker groups.
func ContainsCommandGroup(path string) bool {
	for part := range strings.SplitSeq(path, "/") {
		if strings.HasPrefix(part, prefix) {
			return true
		}
	}
	return false
}
