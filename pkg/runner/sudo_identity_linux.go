package runner

import (
	"errors"
	"net"
	"os"
	"strconv"
	"sync"

	"github.com/alpacax/alpamon/v2/internal/commandgroup"
	"github.com/alpacax/alpamon/v2/pkg/exposure"
	"golang.org/x/sys/unix"
)

// sudoPeerHandle pins the task associated with the connecting socket.
func sudoPeerHandle(conn net.Conn, pid int) (sudoPeerBinding, func()) {
	return bindSudoPeer(pid, func() (int, error) {
		var pidfd int
		err := controlUnixConn(conn, func(fd int) error {
			var err error
			pidfd, err = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
			return err
		})
		return pidfd, err
	}, sudoProcessStart)
}

func bindSudoPeer(pid int, peerFD func() (int, error), processStart func(int) (uint64, bool)) (sudoPeerBinding, func()) {
	pidfd, err := peerFD()
	if errors.Is(err, unix.ENOPROTOOPT) {
		// Older kernels expose only the numeric peer PID. Capture its generation
		// before reading the request and check it again after observing metadata.
		start, _ := processStart(pid)
		return sudoPeerBinding{state: func() sudoPeerState {
			current, _ := processStart(pid)
			switch {
			case start != 0 && current != 0 && current != start:
				return sudoPeerGone
			case start == 0 || current == 0:
				return sudoPeerUnknown
			default:
				return sudoPeerLive
			}
		}}, func() {}
	}
	if err != nil {
		state := sudoPeerUnknown
		if errors.Is(err, unix.ESRCH) {
			state = sudoPeerGone
		}
		return sudoPeerBinding{state: func() sudoPeerState { return state }}, func() {}
	}
	witness := pidfdWitness(pidfd)
	return sudoPeerBinding{
		state: witness.state,
		retain: func() (sudoPeerWitness, bool) {
			fd, err := unix.FcntlInt(uintptr(pidfd), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				return sudoPeerWitness{}, false
			}
			return pidfdWitness(fd), true
		},
	}, witness.release
}

func pidfdWitness(pidfd int) sudoPeerWitness {
	return sudoPeerWitness{
		state: func() sudoPeerState {
			fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
			for {
				n, err := unix.Poll(fds, 0)
				switch {
				case errors.Is(err, unix.EINTR):
					continue
				case err != nil:
					return sudoPeerUnknown
				case n == 0:
					return sudoPeerLive
				case fds[0].Revents&unix.POLLIN != 0:
					return sudoPeerGone
				default:
					return sudoPeerUnknown
				}
			}
		},
		release: func() { _ = unix.Close(pidfd) },
	}
}

// Linux exposes the boot user namespace at a reserved proc namespace inode.
const initialUserNamespaceInode = 4026531837

func sudoUIDWithNamespace(uid string, namespace uint64) string {
	if uid == "0" && namespace != initialUserNamespaceInode {
		return ""
	}
	return uid
}

func sudoProcessUID(pid int) string {
	uid := commandgroup.RealUID(pid)
	if uid != "0" {
		return uid
	}
	var stat unix.Stat_t
	if unix.Stat("/proc/"+strconv.Itoa(pid)+"/ns/user", &stat) != nil {
		return ""
	}
	return sudoUIDWithNamespace(uid, stat.Ino)
}

func sudoClientDisconnected(conn *net.UnixConn) bool {
	var disconnected bool
	err := controlUnixConn(conn, func(fd int) error {
		fds := []unix.PollFd{{Fd: int32(fd)}}
		_, err := unix.Poll(fds, 0)
		disconnected = fds[0].Revents&unix.POLLHUP != 0
		return err
	})
	return err == nil && disconnected
}

var sudoUnifiedHierarchy = sync.OnceValue(func() bool { return commandgroup.Path(os.Getpid()) != "" })

func onlyAlpaconSudoGrant(pid int, uid string) (bool, string) {
	return exposure.OnlyAlpaconSudoGrant(pid, uid)
}
