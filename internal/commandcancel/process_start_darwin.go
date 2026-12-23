package commandcancel

import "golang.org/x/sys/unix"

// ProcessInfo returns the record that the kernel has of pid, or ESRCH when it has
// none. unix.SysctlKinfoProc answers EIO then, as after a read that failed.
func ProcessInfo(pid int) (*unix.KinfoProc, error) {
	records, err := unix.SysctlKinfoProcSlice("kern.proc.pid", pid)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, unix.ESRCH
	}
	return &records[0], nil
}

// ProcessStartTime returns the process start time in Unix epoch milliseconds.
func ProcessStartTime(pid int) (int64, error) {
	info, err := ProcessInfo(pid)
	if err != nil {
		return 0, err
	}
	started := info.Proc.P_starttime
	return started.Sec*1000 + int64(started.Usec)/1000, nil
}
