//go:build !linux && !windows

package commandcancel

import (
	"errors"
	"syscall"

	"github.com/shirou/gopsutil/v4/process"
	"golang.org/x/sys/unix"
)

// ProcessStartTime returns the process start time in Unix epoch milliseconds.
func ProcessStartTime(pid int) (int64, error) {
	p, err := process.NewProcess(int32(pid))
	if err != nil {
		return 0, err
	}
	return createTime(p)
}

func createTime(p *process.Process) (int64, error) {
	started, err := p.CreateTime()
	if err != nil {
		return 0, LookupError(int(p.Pid), err)
	}
	return started, nil
}

// LookupError adds ESRCH to the EIO a process table lookup reports for a missing
// pid if getsid confirms the exit. Any other failure is returned as is.
func LookupError(pid int, err error) error {
	if !errors.Is(err, syscall.EIO) {
		return err
	}
	if _, sidErr := unix.Getsid(pid); errors.Is(sidErr, syscall.ESRCH) {
		return errors.Join(err, syscall.ESRCH)
	}
	return err
}
