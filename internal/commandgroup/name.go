package commandgroup

import "strings"

const prefix = "alpamon-command-"

// ContainsCommandGroup checks for a direct command group or one of its descendants.
func ContainsCommandGroup(parent, path string) bool {
	relative, ok := strings.CutPrefix(path, strings.TrimSuffix(parent, "/")+"/")
	child, _, _ := strings.Cut(relative, "/")
	return parent != "" && ok && strings.HasPrefix(child, prefix)
}
