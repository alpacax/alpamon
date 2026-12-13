package common

import "fmt"

// VerifiedFilePath returns the child-visible path naming the inherited,
// digest-verified descriptor.
//
// The agent opens the source with the execution account's permissions, then
// seals a copy and verifies its digest. Reopening the inherited descriptor
// gives the interpreter the same immutable bytes that passed verification.
func VerifiedFilePath() (string, error) {
	return fmt.Sprintf("/proc/self/fd/%d", VerifiedFileChildFD), nil
}
