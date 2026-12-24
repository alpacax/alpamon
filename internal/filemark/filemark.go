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

// Same reports whether the file marked now is the one a saved mark was made of. An update
// of the system can add the time later, so a saved mark without one compares only the
// inode number, and a copy in another container passes if its file has the same number.
func Same(saved, now string) bool {
	inode, made, _ := strings.Cut(saved, " ")
	inodeNow, madeNow, _ := strings.Cut(now, " ")
	return inode != "" && inode == inodeNow && (made == "" || made == madeNow)
}
