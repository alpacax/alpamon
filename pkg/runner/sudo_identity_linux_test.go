package runner

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestSudoPeerPIDFD(t *testing.T) {
	_, server := dialAuthSocket(t)
	err := controlUnixConn(server, func(fd int) error {
		pidfd, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		if err != nil {
			return err
		}
		return unix.Close(pidfd)
	})
	if err == unix.ENOPROTOOPT {
		t.Skip("kernel lacks SO_PEERPIDFD")
	}
	require.NoError(t, err)

	binding, release := sudoPeerHandle(server, os.Getpid())
	defer release()
	assert.Equal(t, sudoPeerLive, binding.state())
}

func TestSudoPeerPIDFDPoll(t *testing.T) {
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	require.NoError(t, err)
	binding, release := bindSudoPeer(8, func() (int, error) { return fd, nil }, nil)
	defer release()
	require.Equal(t, sudoPeerLive, binding.state())
	// A readable pidfd reports task exit. Use an eventfd to make that
	// transition deterministic without creating a process.
	_, err = unix.Write(fd, []byte{1, 1, 1, 1, 1, 1, 1, 1})
	require.NoError(t, err)
	assert.Equal(t, sudoPeerGone, binding.state())
}

func TestSudoPeerStartTimeFallback(t *testing.T) {
	start := uint64(42)
	binding, release := bindSudoPeer(8, func() (int, error) {
		return -1, unix.ENOPROTOOPT
	}, func(pid int) (uint64, bool) {
		assert.Equal(t, 8, pid)
		return start, false
	})
	defer release()
	require.Equal(t, sudoPeerLive, binding.state())
	start++
	assert.Equal(t, sudoPeerGone, binding.state(), "a replacement process cannot validate the original peer")
	start = 0
	assert.Equal(t, sudoPeerUnknown, binding.state(), "an unreadable generation cannot validate a route")
}

func TestSudoRoutingSignalsAndReusedGenerations(t *testing.T) {
	const leader, parent, peer = 10, 20, 30
	for _, tc := range []struct {
		name      string
		sid       int
		parent    int
		group     string
		kind      string
		legacy    bool
		replace   int
		wantMatch bool
		wantOwned bool
	}{
		{name: "Websh SID alone", sid: leader, parent: 1, kind: TrackerKindWebsh, wantMatch: true, wantOwned: true},
		{name: "Websh ancestry alone", sid: peer, parent: parent, kind: TrackerKindWebsh, wantMatch: true, wantOwned: true},
		{name: "detached Websh", sid: peer, parent: 1, kind: TrackerKindWebsh},
		{name: "reused SID", sid: leader, parent: 1, kind: TrackerKindWebsh, replace: leader},
		{name: "reused ancestor", sid: peer, parent: parent, kind: TrackerKindWebsh, replace: parent},
		{name: "reused peer", sid: leader, parent: 1, kind: TrackerKindWebsh, replace: peer},
		{name: "detached command", sid: peer, parent: 1, group: "/agent/cmd/worker/child", kind: TrackerKindCommand, wantMatch: true, wantOwned: true},
		{name: "sibling group", sid: peer, parent: 1, group: "/agent/cmd-other", kind: TrackerKindCommand},
		{name: "reused command leader", sid: peer, parent: 1, group: "/agent/cmd", kind: TrackerKindCommand, replace: leader, wantOwned: true},
		{name: "ungrouped command SID", legacy: true, sid: leader, parent: 1, kind: TrackerKindCommand, wantMatch: true, wantOwned: true},
		{name: "ungrouped command direct parent", legacy: true, sid: peer, parent: leader, kind: TrackerKindCommand, wantMatch: true, wantOwned: true},
		{name: "ungrouped command distant ancestor", legacy: true, sid: peer, parent: parent, kind: TrackerKindCommand},
	} {
		t.Run(tc.name, func(t *testing.T) {
			am := newTestAuthManager()
			owner := &SessionInfo{PID: leader, processStart: 10, Kind: tc.kind}
			am.pidToSessionMap[leader] = owner
			if tc.group != "" {
				owner.groupPath = "/agent/cmd"
				am.commandOwners = map[string]*SessionInfo{owner.groupPath: owner}
			}
			starts := map[int]uint64{leader: 10, parent: 20, peer: 30}
			parents := map[int]int{leader: 1, parent: leader, peer: tc.parent}
			id := observeSudoIdentity(peer, sudoPeerBinding{state: func() sudoPeerState { return sudoPeerLive }}, sudoProcessView{
				unified: !tc.legacy,
				start:   func(pid int) (uint64, bool) { return starts[pid], false },
				sid:     func(int) (int, bool) { return tc.sid, true },
				parent:  func(pid int) (int, bool) { return parents[pid], true },
				group:   func(int) string { return tc.group },
				uid:     func(int) string { return "4300" },
			})
			if tc.replace != 0 {
				starts[tc.replace] = 40
			}
			route, owned := am.sudoSessionLocked(id)
			if tc.wantMatch {
				assert.Same(t, owner, route)
			} else {
				assert.Nil(t, route)
			}
			assert.Equal(t, tc.wantOwned, owned)
		})
	}
}

func TestSudoFallbackRejectsReplacementDuringObservation(t *testing.T) {
	const pid = 42
	start := uint64(10)
	lookup := func(int) (uint64, bool) { return start, false }
	binding, closeBinding := bindSudoPeer(pid, func() (int, error) {
		return -1, unix.ENOPROTOOPT
	}, lookup)
	defer closeBinding()
	id := observeSudoIdentity(pid, binding, sudoProcessView{
		unified: true,
		start:   lookup,
		sid:     func(int) (int, bool) { return pid, true },
		parent:  func(int) (int, bool) { return 1, true },
		group: func(int) string {
			start++
			return "/agent/old-command"
		},
		uid: func(int) string { return "4300" },
	})
	assert.True(t, id.invalid)
	assert.Empty(t, id.group)
	assert.Equal(t, sudoPeerGone, binding.state())
}

func TestSudoPIDFDAcquisitionFailureRetainsKnownOwner(t *testing.T) {
	binding, closeBinding := bindSudoPeer(42, func() (int, error) {
		return -1, unix.EMFILE
	}, nil)
	defer closeBinding()
	am := newTestAuthManager()
	owner := &SessionInfo{}
	require.True(t, am.rememberCheckedSudoLocked(42, 123, owner, nil))
	id := observeSudoIdentity(42, binding, sudoProcessView{})
	route, owned := am.applyCheckedOwnerLocked(42, id, nil, false)
	assert.Nil(t, route)
	assert.True(t, owned)
}
