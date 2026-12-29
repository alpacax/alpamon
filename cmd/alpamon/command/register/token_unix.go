//go:build !windows

package register

import (
	"os"

	"golang.org/x/sys/unix"
)

func pipeInputReady(file *os.File) (bool, error) {
	fds := []unix.PollFd{{Fd: int32(file.Fd()), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	return n > 0, err
}
