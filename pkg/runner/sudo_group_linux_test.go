package runner

import (
	"encoding/json"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"reflect"
	"testing"
	"testing/fstest"
	"testing/synctest"

	"github.com/alpacax/alpamon/v2/internal/commandgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type ownershipPeer struct {
	group, uid  string
	sid, parent int
	owns        func(string) bool
}

func (p ownershipPeer) exchange(t *testing.T, am *AuthManager, kind string, response any) {
	t.Helper()
	resolve := func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
		return observeSudoIdentity(pid, parent, sudoPeerBinding{state: func() sudoPeerState { return sudoPeerLive }}, sudoProcessView{
			unified:   true,
			start:     func(int) (uint64, bool) { return 42, false },
			sid:       func(int) (int, bool) { return p.sid, true },
			parent:    func(i int) (int, bool) { return parent, i == pid },
			group:     func(int) string { return p.group },
			uid:       func(int) string { return p.uid },
			ownsGroup: p.owns,
		})
	}
	client, agent := net.Pipe()
	defer func() { require.NoError(t, client.Close()) }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		am.handleSudoRequestWithIdentity(agent, resolve, func(int) (int, bool) { return p.sid, true })
	}()
	req := holdTestRequest("900", false)
	req.Type, req.PPID = kind, p.parent
	require.NoError(t, json.NewEncoder(client).Encode(req))
	require.NoError(t, json.NewDecoder(client).Decode(response))
	<-done
}

func (p ownershipPeer) checkLocal(t *testing.T, am *AuthManager, deny bool) {
	t.Helper()
	var approval SudoApprovalResponse
	p.exchange(t, am, "sudo_approval", &approval)
	assert.Equal(t, !deny, approval.Approved)
	assert.Equal(t, deny, approval.IsAlpconUser)
	if deny {
		assert.Equal(t, "No Authority", approval.Reason)
	}
	var check IsAlpconResponse
	p.exchange(t, am, "check_user", &check)
	assert.False(t, check.IsAlpconUser)
	assert.Equal(t, deny, check.UnmatchedSession)
}

func TestSudoGroupWiring(t *testing.T) {
	root := fstest.MapFS{
		"proc/1/comm":        {Data: []byte("systemd\n")},
		"run/systemd/system": {Mode: fs.ModeDir},
	}
	am := newAuthManager(nil, root)
	assert.True(t, am.systemdPID1)
	delete(root, "run/systemd/system")
	assert.False(t, newAuthManager(nil, root).systemdPID1)

	id := sudoIdentityFor(os.Getpid(), os.Getppid(), sudoPeerBinding{state: func() sudoPeerState { return sudoPeerLive }})
	require.NotNil(t, id.process.ownsGroup)
	assert.Equal(t, reflect.ValueOf(commandgroup.Owns).Pointer(), reflect.ValueOf(id.process.ownsGroup).Pointer())
}

func TestOwnershipReleaseMatrix(t *testing.T) {
	const service = "/system.slice/alpamon.service"
	for _, base := range []string{service, "/other.slice/custom.service"} {
		for _, kind := range []string{TrackerKindWebsh, TrackerKindCommand} {
			for _, phase := range []string{"live", "closed", "restart", "checked-restart"} {
				t.Run(base[1:]+"/"+kind+"/"+phase, func(t *testing.T) {
					newManager := func() *AuthManager {
						am := newTestAuthManager()
						am.systemdPID1 = true
						if base == service {
							am.systemdGroup = base
						}
						return am
					}
					group := base + "/alpamon-command-fixture"
					am := newManager()
					owner := &SessionInfo{PID: holdTestPPID, Kind: kind, groupPath: group, processStart: 42, Requests: make(map[string]*SudoRequest)}
					if kind == TrackerKindCommand {
						owner.CommandID = "command"
						am.commandOwners = map[string]*SessionInfo{group: owner}
					} else {
						owner.SessionID = holdTestSession
					}
					am.pidToSessionMap[owner.PID] = owner
					peer := ownershipPeer{group: group, uid: "1000", sid: 900, parent: 1, owns: func(path string) bool {
						if assert.True(t, am.mu.TryLock()) {
							am.mu.Unlock()
						}
						return inSudoCommandGroup(path, group)
					}}
					if phase == "checked-restart" {
						before := peer
						before.sid, before.parent = owner.PID, owner.PID
						var check IsAlpconResponse
						before.exchange(t, am, "check_user", &check)
						require.True(t, check.IsAlpconUser)
						require.True(t, am.checkedSudo[900].positive)
					}
					switch phase {
					case "closed":
						am.removeSudoOwner(owner.PID, owner)
						delete(am.commandOwners, group)
					case "restart", "checked-restart":
						am = newManager()
					}
					peer.checkLocal(t, am, true)
					peer.group += "/worker"
					peer.checkLocal(t, am, true)
				})
			}
		}
	}
}

func TestSudoGroupScope(t *testing.T) {
	const group = "/alpamon-command-test"
	for _, tc := range []struct {
		name, uid, path string
		systemd, deny   bool
	}{
		{"marked", "1000", group, true, true},
		{"root", "0", group, true, false},
		{"SSH after daemon restart without systemd", "1000", group, false, false},
		{"different unit", "1000", "/system.slice/other.service", true, false},
		{"unplaced", "1000", "/user.slice", true, false},
		{"unknown uid", "", group, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			am := newTestAuthManager()
			am.systemdPID1 = tc.systemd
			peer := ownershipPeer{uid: tc.uid, group: tc.path, sid: 900, parent: 1, owns: func(path string) bool { return path == group }}
			peer.checkLocal(t, am, tc.deny)
			am.sudoStopped = true
			peer.checkLocal(t, am, tc.deny)
		})
	}
}

func TestSudoGroupRechecksMembership(t *testing.T) {
	am := newTestAuthManager()
	am.systemdPID1 = true
	group := "/alpamon-command-test"
	id := observeSudoIdentity(900, 1, sudoPeerBinding{state: func() sudoPeerState { return sudoPeerLive }}, sudoProcessView{
		unified: true,
		start:   func(int) (uint64, bool) { return 42, false },
		sid:     func(int) (int, bool) { return 900, true },
		parent:  func(int) (int, bool) { return 1, true },
		uid:     func(int) string { return "1000" },
		group:   func(int) string { return group },
		ownsGroup: func(string) bool {
			group = "/system.slice/other.service"
			return true
		},
	})
	assert.False(t, am.ownsSudoGroup(id))
}

func TestSudoGroupKeepsLiveRoutes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		sid, parent int
	}{
		{"script", 900, holdTestPPID},
		{"expect", holdTestPPID, 810},
		{"setsid sudo", 901, holdTestPPID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &fakeAlpacon{approvalBody: `{"status":"mfa_required"}`}
				am := newHoldTestManager(t, server)
				am.systemdPID1 = true
				owner := am.pidToSessionMap[holdTestPPID]
				owner.groupPath, owner.processStart = "/alpamon-command-test", 42
				peer := ownershipPeer{uid: "1000", group: owner.groupPath, sid: tc.sid, parent: tc.parent, owns: func(string) bool { t.Error("unexpected group read"); return true }}
				var check IsAlpconResponse
				peer.exchange(t, am, "check_user", &check)
				assert.True(t, check.IsAlpconUser)
				var approval SudoApprovalResponse
				peer.exchange(t, am, "sudo_approval", &approval)
				posts := server.recorded()
				require.Len(t, posts, 1)
				assert.Equal(t, "/api/websh/sessions/"+holdTestSession+"/sudo-approval/", posts[0].path)
			})
		})
	}
}

func TestSudoGroupDuringTerminalClose(t *testing.T) {
	am := newTestAuthManager()
	am.systemdPID1 = true
	cmd := exec.Command("true")
	require.NoError(t, cmd.Start())
	owner := &SessionInfo{SessionID: holdTestSession, groupPath: "/alpamon-command-terminal"}
	am.AddPIDSessionMapping(cmd.Process.Pid, owner)
	cleaned := false
	pc := &PtyClient{sessionID: holdTestSession, manager: NewTerminalManager(am), cmd: cmd, sudoOwner: owner}
	pc.closeSudoGroup = func() { cleaned = true }
	pc.releaseWorkSession = func() {
		_, found := am.LookupPID(cmd.Process.Pid)
		require.False(t, found)
		require.False(t, cleaned)
		peer := ownershipPeer{uid: "1000", sid: 900, parent: 1, group: owner.groupPath, owns: func(path string) bool { return path == owner.groupPath }}
		peer.checkLocal(t, am, true)
	}
	pc.close()
	assert.True(t, cleaned)
}
