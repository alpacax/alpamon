package common

import "fmt"

// VerifiedFilePath returns the child-visible path naming the inherited,
// digest-verified descriptor.
//
// The agent opens the source with the execution account's permissions and
// verifies the digest of an unlinked copy. macOS resolves /dev/fd/N by
// duplicating the copy's descriptor, sharing its offset and access mode.
// The verifier rewinds the copy after hashing.
func VerifiedFilePath() (string, error) {
	return fmt.Sprintf("/dev/fd/%d", VerifiedFileChildFD), nil
}
