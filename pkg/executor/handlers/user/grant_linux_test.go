package user

import (
	"os"
	"os/user"
	"path/filepath"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAnAccountCommandDoesNotStartAfterItsConnection(t *testing.T) {
	const ended = "the connection that delivered the command ended before it started"
	previous := utils.PlatformLike
	utils.PlatformLike = "debian"
	t.Cleanup(func() { utils.PlatformLike = previous })
	uid, archive := common.OptionalUint64{Value: 1001, Present: true}, "archive"

	for name, tc := range map[string]struct {
		cmd    string
		args   common.CommandArgs
		absent bool
	}{
		"lock":               {"lockuser", common.CommandArgs{Username: "deploy", UID: 1001, LockUID: uid}, false},
		"unlock":             {"unlockuser", common.CommandArgs{Username: "deploy", UID: 1001, LockUID: uid}, false},
		"archive and delete": {"deluser", common.CommandArgs{Username: "deploy", Home: &archive}, false},
		"delete, absent":     {"deluser", common.CommandArgs{Username: "deploy"}, true},
		"modify":             {"moduser", common.CommandArgs{Username: "deploy", Comment: "x"}, false},
	} {
		for _, when := range []string{"before the handler", "while it waits", "right before the first change"} {
			if when == "right before the first change" && tc.cmd == "moduser" {
				continue // the executor checks each process
			}
			t.Run(name+", "+when, func(t *testing.T) {
				lease := &agentlease.Lease{}
				lease.Protect()
				grant := lease.Install("", "", "1", agentlease.Now().Add(time.Minute))
				f := newLockFixture(t)
				state := filepath.Join(t.TempDir(), "state.json")
				f.l.store.path = state
				home := filepath.Join(f.h.homeRoot, "deploy")
				require.NoError(t, os.Mkdir(home, 0o700))
				lookup := common.ExistingUserLookup("1001")
				if tc.absent {
					lookup = common.AbsentUserLookup
				}
				f.h.lookupUser = func(name string) (*user.User, error) {
					if when == "right before the first change" {
						grant.End()
					}
					return lookup(name)
				}
				if when == "before the handler" {
					grant.End()
				}
				if when == "while it waits" {
					accountLockGate <- struct{}{}
					time.AfterFunc(20*time.Millisecond, func() {
						grant.End()
						<-accountLockGate
					})
				}
				code, output, err := f.h.Execute(agentlease.WithGrant(t.Context(), grant), tc.cmd, &tc.args)
				require.NoError(t, err)
				assert.Equal(t, 1, code)
				assert.Equal(t, ended, output)
				assert.Empty(t, f.exec.GetExecutedCommands())
				assert.NoFileExists(t, state)
				assert.DirExists(t, home)
			})
		}
	}
}
