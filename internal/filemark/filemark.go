// Package filemark tells a file from its copies.
package filemark

import (
	"fmt"
	"os"
	"strings"
)

// Read returns the mark of file: its inode number, and when it was made if the system
// tells that. The mark stays as long as the file does, also when its host or container
// starts again. The device number is not part of it, since a container gets a new one at
// each start. Tests replace Read.
var Read = read

func read(file *os.File) (string, error) {
	inode, seconds, nanoseconds, err := stat(file)
	if err != nil {
		return "", err
	}
	if seconds == 0 && nanoseconds == 0 {
		return fmt.Sprint(inode), nil
	}
	return fmt.Sprintf("%d %d.%09d", inode, seconds, nanoseconds), nil
}

// Same reports whether two marks are of one file. An update of the system can add the
// time later, so it counts only when both have one. Without it only the inode number is
// compared, so a copy in another container passes if its file has the same number.
func Same(a, b string) bool {
	inode, made, _ := strings.Cut(a, " ")
	otherInode, otherMade, _ := strings.Cut(b, " ")
	return inode != "" && inode == otherInode && (made == "" || otherMade == "" || made == otherMade)
}
