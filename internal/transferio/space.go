package transferio

import "fmt"

// CheckSpace fails unless dir's volume has room for size bytes. A size of zero
// or less always fits.
func CheckSpace(dir string, size int64) error {
	if size <= 0 {
		return nil
	}
	free, err := availableSpace(dir)
	if err != nil {
		return fmt.Errorf("check free space in %s: %w", dir, err)
	}
	return compareSpace(dir, size, free)
}

func compareSpace(dir string, size int64, free uint64) error {
	if size > 0 && uint64(size) > free {
		return fmt.Errorf("not enough free space in %s: %d bytes needed, %d available", dir, size, free)
	}
	return nil
}

// availableSpace is replaced in tests.
var availableSpace = AvailableSpace
