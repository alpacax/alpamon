//go:build !windows

package runner

import (
	"errors"
	"syscall"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/commandcancel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMissingProcessRecordRemainsNonOwning(t *testing.T) {
	for _, started := range []int64{0, 100} {
		session := OwnedSession{SID: 980001, StartedAt: started, missing: true}
		lookups := 0
		table := sessionProcessTable{
			members: func(int) ([]int, error) { lookups++; return nil, nil },
			started: func(int) (int64, error) { lookups++; return started, nil },
			pgid:    func(int) (int, error) { lookups++; return session.SID, nil },
		}
		readState := func(int) (procState, error) { lookups++; return procRunning, nil }
		pinSessionWithTable(session, table, readState)
		t.Cleanup(func() { unpinSession(session) })
		sessionPins.mu.Lock()
		_, pinned := sessionPins.m[keyOf(session)]
		sessionPins.mu.Unlock()
		assert.False(t, pinned)
		members, err := refreshSessionPinWithTable(session, nil, table)
		require.NoError(t, err)
		assert.NotNil(t, members)
		assert.Empty(t, members)
		alive, err := ownedSessionStatusWithTable(session, table)
		require.NoError(t, err)
		assert.False(t, alive)
		cancelled := false
		control := newProcessControl(func(string) { cancelled = true }).(*groupProcessControl)
		control.table = table
		control.readState = readState
		control.heldSignals = true // lookup fails closed before any signal, on every host
		for _, action := range []func(string, OwnedWork) (ProcessEffect, error){control.Stop, control.Continue, control.End} {
			effect, err := action(wsID, OwnedWork{Sessions: []OwnedSession{session}})
			require.NoError(t, err)
			assert.Zero(t, effect.AffectedTrees)
			assert.Empty(t, effect.Survivors)
		}
		assert.False(t, cancelled)
		assert.Zero(t, lookups)
	}
}

func TestEndStaysUnconfirmedWhenTheLeaderExitedDuringRegistration(t *testing.T) {
	exitedMidLookup := errors.Join(syscall.EIO, syscall.ESRCH)
	for _, tc := range []struct {
		name    string
		members []int
		want    string
	}{
		{"a child is left in the session", []int{980004}, controlResultFailed},
		{"the session is empty", nil, controlResultConfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestRegistry(&fakeControlServer{})
			r.processStart = func(int) (int64, error) { return 0, exitedMidLookup }
			r.trackProcess(wsID, ownedKindTerminal, "terminal", 980003)
			r.mu.Lock()
			owned := r.session(wsID).owned()
			r.mu.Unlock()
			require.Len(t, owned.Sessions, 1)
			control := newProcessControl(nil).(*groupProcessControl)
			control.table = sessionProcessTable{members: func(int) ([]int, error) { return tc.members, nil }}

			_, err := control.End(wsID, owned)

			assert.Equal(t, tc.want, processResult(err))
			if tc.want == controlResultFailed {
				assert.ErrorIs(t, err, commandcancel.ErrSessionUnverified)
			}
		})
	}
}

func TestRegistrationRecordsAMissingProcessOnlyWhenNoReadFailed(t *testing.T) {
	assert.True(t, missingAtRegistration(syscall.ESRCH))
	assert.False(t, missingAtRegistration(syscall.EIO))
	assert.False(t, missingAtRegistration(nil))
}
