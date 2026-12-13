package utils

// SelfExecPath returns the path a child uses to re-execute the running agent.
// Linux resolves the link in the child after applying its credentials, so the
// child does not need to traverse the agent's installation directory.
func SelfExecPath() (string, error) {
	return "/proc/self/exe", nil
}
