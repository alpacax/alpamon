package runner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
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
		{name: "unplaced Websh ancestry alone", sid: peer, parent: parent, kind: TrackerKindWebsh},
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
			id := observeSudoIdentity(peer, tc.parent, sudoPeerBinding{state: func() sudoPeerState { return sudoPeerLive }}, sudoProcessView{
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
	id := observeSudoIdentity(pid, 1, binding, sudoProcessView{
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
	assert.Equal(t, pid, id.sid)
	assert.Equal(t, sudoPeerGone, binding.state())
}

func TestSudoPIDFDAcquisitionFailureDoesNotUseUnknownGeneration(t *testing.T) {
	binding, closeBinding := bindSudoPeer(42, func() (int, error) {
		return -1, unix.EMFILE
	}, nil)
	defer closeBinding()
	am := newTestAuthManager()
	owner := &SessionInfo{}
	require.True(t, am.rememberCheckedSudoLocked(42, 123, owner, nil))
	id := observeSudoIdentity(42, 1, binding, sudoProcessView{sid: func(int) (int, bool) { return 0, false }})
	_, route, owned, _, _ := am.selectSudoRequest(t.Context(), 42, 1, sudoPeerBinding{},
		func(int, int, sudoPeerBinding) sudoIdentity { return id }, nil)
	am.mu.Unlock()
	assert.Nil(t, route)
	assert.False(t, owned)
}

func TestRetiredCommandGroupWithUnknownSudoPeer(t *testing.T) {
	const service = "/system.slice/alpamon.service"
	const group = service + "/alpamon-command-retired"
	for _, stopped := range []bool{false, true} {
		t.Run("stopped="+strconv.FormatBool(stopped), func(t *testing.T) {
			am := newTestAuthManager()
			am.systemdGroup = service
			am.sudoStopped = stopped
			am.addPIDCommandMapping(42, "retired", "alice", group)
			am.RemovePIDCommandMapping(42, "retired")
			resolve := func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
				return observeSudoIdentity(pid, parent, sudoPeerBinding{state: func() sudoPeerState { return sudoPeerUnknown }}, sudoProcessView{
					unified: true,
					sid:     func(pid int) (int, bool) { return pid, true },
					group:   func(int) string { return group },
					uid:     func(int) string { return "1000" },
				})
			}
			client, agent := net.Pipe()
			defer func() { _ = client.Close() }()
			require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
			go am.handleSudoRequestWithIdentity(agent, resolve)
			req := SudoApprovalRequest{Type: "sudo_approval", PID: 900, PPID: 901, RequestID: "900"}
			require.NoError(t, json.NewEncoder(client).Encode(req))
			var response SudoApprovalResponse
			require.NoError(t, json.NewDecoder(client).Decode(&response))
			assert.False(t, response.Approved)
			assert.Equal(t, "No Authority", response.Reason)
		})
	}
}

func TestSudoWithUnreadableCgroupUsesConfirmedRootIdentity(t *testing.T) {
	for _, tc := range []struct {
		name      string
		uid       string
		peer      sudoPeerState
		blocked   bool
		unmatched bool
	}{
		{name: "root allowed by local policy", uid: "0", peer: sudoPeerLive},
		{name: "root blocked by local policy", uid: "0", peer: sudoPeerLive, blocked: true},
		{name: "non-root", uid: "1000", peer: sudoPeerLive, unmatched: true},
		{name: "UID unavailable", peer: sudoPeerLive, unmatched: true},
		{name: "peer unconfirmed", uid: "0", peer: sudoPeerUnknown, unmatched: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				am := newTestAuthManager()
				am.systemdGroup = "/system.slice/alpamon.service"
				am.UpdateBlockLocalSudo(tc.blocked)
				resolve := func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
					return observeSudoIdentity(pid, parent, sudoPeerBinding{state: func() sudoPeerState { return tc.peer }}, sudoProcessView{
						unified: true,
						start:   func(int) (uint64, bool) { return 42, false },
						sid:     func(int) (int, bool) { return pid, true },
						parent:  func(int) (int, bool) { return 1, true },
						group:   func(int) string { return "" },
						uid:     func(int) string { return tc.uid },
					})
				}
				exchange := func(kind string, response any) {
					client, agent := net.Pipe()
					defer func() { _ = client.Close() }()
					go am.handleSudoRequestWithIdentity(agent, resolve)
					req := SudoApprovalRequest{Type: kind, PID: 900, PPID: 1, RequestID: "900"}
					require.NoError(t, json.NewEncoder(client).Encode(req))
					require.NoError(t, json.NewDecoder(client).Decode(response))
				}
				var check IsAlpconResponse
				exchange("check_user", &check)
				assert.False(t, check.IsAlpconUser)
				assert.Equal(t, tc.blocked || tc.unmatched, check.UnmatchedSession)
				var approval SudoApprovalResponse
				exchange("sudo_approval", &approval)
				assert.Equal(t, !tc.blocked && !tc.unmatched, approval.Approved)
			})
		})
	}
}

func TestSudoFromActiveAndRetiredProcessesWithoutCommandGroups(t *testing.T) {
	const service = "/system.slice/alpamon.service"
	for _, tc := range []struct {
		name     string
		group    string
		uid      string
		owner    string
		retired  bool
		keptSID  bool
		path     string
		ownerKey string
		ownerID  string
	}{
		{name: "retired command", group: service, uid: "1000", owner: TrackerKindCommand, retired: true},
		{name: "live command", group: service, uid: "1000", owner: TrackerKindCommand, path: "/api/sudo/approval/", ownerKey: "command_id", ownerID: "command"},
		{name: "live Websh", group: service, uid: "1000", owner: TrackerKindWebsh, path: "/api/websh/sessions/" + holdTestSession + "/sudo-approval/", ownerKey: "session_id", ownerID: holdTestSession},
		{name: "su keeps Websh SID", keptSID: true, group: "/user.slice", uid: "1001", owner: TrackerKindWebsh, path: "/api/websh/sessions/" + holdTestSession + "/sudo-approval/", ownerKey: "session_id", ownerID: holdTestSession},
		{name: "local user", group: "/user.slice", uid: "1000"},
		{name: "root in the agent cgroup", group: service, uid: "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &fakeAlpacon{approvalBody: `{"status":"mfa_required"}`}
				am := newHoldTestManager(t, server)
				am.systemdGroup = service
				if tc.owner != TrackerKindWebsh {
					am.RemovePIDSessionMapping(holdTestPPID)
				}
				if tc.owner == TrackerKindCommand {
					am.AddPIDCommandMapping(holdTestPPID, "command", "alice")
					if tc.retired {
						am.RemovePIDCommandMapping(holdTestPPID, "command")
					}
				}
				req := holdTestRequest("900", false)
				sid := holdTestPPID
				if tc.keptSID {
					req.PPID = 810
					am.pidToSessionMap[holdTestPPID].Username = "other"
				} else if tc.owner != TrackerKindWebsh {
					req.PPID = 1
				} else {
					sid = req.PID
				}
				resolve := func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
					return observeSudoIdentity(pid, parent, sudoPeerBinding{state: func() sudoPeerState { return sudoPeerLive }}, sudoProcessView{
						unified: true,
						start:   func(int) (uint64, bool) { return 42, false },
						sid:     func(int) (int, bool) { return sid, true },
						parent:  func(candidate int) (int, bool) { return parent, candidate == pid },
						group:   func(int) string { return tc.group },
						uid:     func(int) string { return tc.uid },
					})
				}
				exchange := func(kind string, response any) {
					client, agent := net.Pipe()
					defer func() { _ = client.Close() }()
					go am.handleSudoRequestWithIdentity(agent, resolve)
					request := req
					request.Type = kind
					require.NoError(t, json.NewEncoder(client).Encode(request))
					require.NoError(t, json.NewDecoder(client).Decode(response))
				}
				var check IsAlpconResponse
				exchange("check_user", &check)
				assert.Equal(t, tc.path != "", check.IsAlpconUser)
				assert.Equal(t, tc.retired, check.UnmatchedSession)
				var approval SudoApprovalResponse
				exchange("sudo_approval", &approval)
				posts := server.recorded()
				if tc.path == "" {
					assert.Empty(t, posts)
					assert.Equal(t, !tc.retired, approval.Approved)
					if tc.retired {
						assert.Equal(t, "No Authority", approval.Reason)
					}
					return
				}
				require.Len(t, posts, 1)
				assert.Equal(t, tc.path, posts[0].path)
				assert.Equal(t, tc.ownerID, posts[0].body[tc.ownerKey])
			})
		})
	}
}

// releaseSnapshotOwner mirrors v2.9.3's lookup using the map at its release
// decision point, independently of the enhanced classifier.
func releaseSnapshotOwner(owners map[int]*SessionInfo, sid int, sidOK bool, parent int) (*SessionInfo, bool) {
	if sidOK {
		if owner, ok := owners[sid]; ok {
			return owner, true
		}
	}
	owner, ok := owners[parent]
	return owner, ok
}

func TestSudoApprovalMatchesMain(t *testing.T) {
	for _, tc := range []struct {
		name        string
		peerState   sudoPeerState
		noStart     bool
		oldKernel   bool
		uid         string
		absentStart bool
		group       string
		useSID      bool
		grouped     bool
		fillCache   bool
		failRetain  bool
		removeOwner bool
		newMatch    string
	}{
		{name: "peer handle unavailable with SID", peerState: sudoPeerUnknown, useSID: true},
		{name: "peer handle unavailable with direct parent", peerState: sudoPeerUnknown},
		{name: "process start unavailable in unrelated cgroup", peerState: sudoPeerLive, noStart: true, group: "/local"},
		{name: "stat ENOENT with SID", peerState: sudoPeerLive, absentStart: true, useSID: true, grouped: true},
		{name: "stat ENOENT with direct parent", peerState: sudoPeerLive, absentStart: true, grouped: true},
		{name: "old kernel hidden SID", absentStart: true, oldKernel: true, useSID: true, grouped: true},
		{name: "old kernel hidden parent", absentStart: true, oldKernel: true, grouped: true},
		{name: "initial namespace root with cgroup only", peerState: sudoPeerLive, grouped: true, group: "/agent/command", newMatch: "group", uid: "0"},
		{name: "child namespace root with cgroup only", peerState: sudoPeerLive, grouped: true, group: "/agent/command", newMatch: "group", uid: ""},
		{name: "grouped owner without cgroup evidence with SID", peerState: sudoPeerLive, grouped: true, useSID: true},
		{name: "grouped owner without cgroup evidence with direct parent", peerState: sudoPeerLive, grouped: true, group: "/local"},
		{name: "positive record at owner limit", peerState: sudoPeerLive, fillCache: true, grouped: true},
		{name: "positive record descriptor duplication failure", peerState: sudoPeerLive, failRetain: true, grouped: true},
		{name: "uncached approval after session ends", peerState: sudoPeerLive, failRetain: true, removeOwner: true},
		{name: "cgroup-only peer", peerState: sudoPeerLive, grouped: true, group: "/agent/command", newMatch: "group"},
		{name: "distant Websh ancestor without placement", peerState: sudoPeerLive, newMatch: "distant"},
		{name: "placed distant Websh ancestor", peerState: sudoPeerLive, grouped: true, group: "/agent/command", newMatch: "distant"},
		{name: "unrecognized peer without placement", peerState: sudoPeerLive, newMatch: "unrecognized"},
	} {
		for _, blockLocal := range []bool{false, true} {
			t.Run(tc.name+"/block_local_sudo="+strconv.FormatBool(blockLocal), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					const pid = 2147483647
					req := holdTestRequest(strconv.Itoa(pid), false)
					sid, parent := pid, req.PPID
					if tc.useSID {
						sid, parent = req.PPID, 1
					}
					const intermediate = 42
					if tc.newMatch != "" {
						parent = intermediate
					}
					req.PPID = parent
					type outcome struct {
						check IsAlpconResponse
						path  string
						owner any
						allow bool
					}
					server := &fakeAlpacon{approvalBody: `{"status":"mfa_required"}`}
					am := newHoldTestManager(t, server)
					am.UpdateBlockLocalSudo(blockLocal)
					owner := am.pidToSessionMap[holdTestPPID]
					owner.processStart = 10
					if tc.grouped {
						owner.groupPath = "/agent/command"
						if tc.newMatch != "distant" {
							owner.Kind, owner.CommandID, owner.SessionID = TrackerKindCommand, "command", ""
						}
					}

					// v2.9.3 uses this unchanged lookup for both socket
					// requests. A match sets the positive flag and selects the
					// approval endpoint before consulting the server.
					releaseOwner, found := releaseSnapshotOwner(am.pidToSessionMap, sid, true, parent)
					require.Equal(t, tc.newMatch == "", found)
					release := outcome{check: IsAlpconResponse{
						Type: "is_alpacon_response", Username: req.Username, Groupname: req.Groupname,
						PID: req.PID, PPID: req.PPID, IsAlpconUser: found,
					}}
					if !found {
						release.allow = !blockLocal
					} else if releaseOwner.Kind == TrackerKindCommand {
						release.path, release.owner = "/api/sudo/approval/", releaseOwner.CommandID
					} else {
						release.path, release.owner = "/api/websh/sessions/"+releaseOwner.SessionID+"/sudo-approval/", releaseOwner.SessionID
					}

					run := func(resolve sudoIdentityResolver) outcome {
						if tc.fillCache {
							am.checkedSudo = make(map[int]checkedSudoRecord)
							for i := 1; i <= maxCheckedSudoPerOwner; i++ {
								am.checkedSudo[i] = checkedSudoRecord{owner: owner, positive: true,
									witness: sudoPeerWitness{state: func() sudoPeerState { return sudoPeerLive }}}
							}
						}
						exchange := func(kind string, response any) {
							client, agent := net.Pipe()
							defer func() { _ = client.Close() }()
							go am.handleSudoRequestWithIdentity(agent, resolve, func(int) (int, bool) { return sid, true })
							request := req
							request.Type = kind
							data, err := json.Marshal(request)
							require.NoError(t, err)
							_, err = client.Write(data)
							require.NoError(t, err)
							require.NoError(t, json.NewDecoder(client).Decode(response))
						}
						var result outcome
						exchange("check_user", &result.check)
						require.Equal(t, found, result.check.IsAlpconUser, "PAM must only request approval for a release match")
						if tc.removeOwner {
							synctest.Wait()
							require.NotContains(t, am.checkedSudo, pid)
							am.RemovePIDSessionMapping(holdTestPPID)

							// Main re-runs the lookup on approval and allows a
							// local request when block_local_sudo is false.
							am.mu.RLock()
							_, found := releaseSnapshotOwner(am.pidToSessionMap, sid, true, parent)
							am.mu.RUnlock()
							require.False(t, found)
							release.path, release.owner, release.allow = "", nil, !blockLocal
						}
						var approval SudoApprovalResponse
						exchange("sudo_approval", &approval)
						synctest.Wait()
						posts := server.recorded()
						result.allow = approval.Approved
						if tc.newMatch != "" {
							assert.Empty(t, posts)
							wantDenial := tc.grouped && tc.uid != "0"
							assert.Equal(t, blockLocal || wantDenial, result.check.UnmatchedSession)
							assert.Equal(t, release.allow && !wantDenial, result.allow)
							return result
						}
						if tc.removeOwner {
							assert.Empty(t, posts)
							assert.False(t, approval.IsAlpconUser)
							if blockLocal {
								assert.Equal(t, "No Authority", approval.Reason)
							} else {
								assert.Equal(t, "Approved", approval.Reason)
							}
							return result
						}
						require.Len(t, posts, 1)
						result.path = posts[0].path
						if tc.grouped {
							result.owner = posts[0].body["command_id"]
						} else {
							result.owner = posts[0].body["session_id"]
						}
						if tc.fillCache || tc.failRetain {
							assert.NotContains(t, am.checkedSudo, pid)
						}
						return result
					}
					current := run(func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
						binding := sudoPeerBinding{
							state:  func() sudoPeerState { return tc.peerState },
							retain: func() (sudoPeerWitness, bool) { return sudoPeerWitness{}, !tc.failRetain },
						}
						if tc.oldKernel {
							var closeBinding func()
							binding, closeBinding = bindSudoPeer(pid, func() (int, error) {
								return -1, unix.ENOPROTOOPT
							}, func(int) (uint64, bool) { return 0, true })
							defer closeBinding()
						}
						return observeSudoIdentity(pid, parent, binding, sudoProcessView{
							unified: true,
							start: func(candidate int) (uint64, bool) {
								if candidate == pid {
									if tc.absentStart {
										return 0, true
									}
									if tc.noStart {
										return 0, false
									}
									return 20, false
								}
								return 10, false
							},
							sid: func(int) (int, bool) { return sid, true },
							parent: func(candidate int) (int, bool) {
								if tc.newMatch == "distant" && candidate == intermediate {
									return holdTestPPID, true
								}
								return parent, candidate == pid
							},
							group: func(int) string { return tc.group },
							uid: func(int) string {
								if tc.name == "child namespace root with cgroup only" {
									return sudoUIDWithNamespace("0", initialUserNamespaceInode+1)
								}
								if tc.uid == "0" {
									return sudoUIDWithNamespace("0", initialUserNamespaceInode)
								}
								return "4300"
							},
						})
					})
					if tc.newMatch == "" || !tc.grouped {
						// A blocked local check now stops PAM before password fallback.
						want := release
						want.check.UnmatchedSession = blockLocal && !found
						assert.Equal(t, want, current)
					}
				})
			})
		}
	}
}

func TestSudoOldKernelHiddenLivePeerMatchesRelease(t *testing.T) {
	for _, mode := range []string{"sid", "parent", "sid before parent", "unowned"} {
		for _, block := range []bool{false, true} {
			for _, allow := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/block=%t/server=%t", mode, block, allow), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						server := &fakeAlpacon{approvalBody: "{}"}
						am := newHoldTestManager(t, server)
						am.UpdateBlockLocalSudo(block)
						const pid, sid = 30, 40
						req := holdTestRequest("30", false)
						req.PPID = 1
						if mode == "parent" || mode == "sid before parent" {
							req.PPID = holdTestPPID
						}
						if mode == "sid" || mode == "sid before parent" {
							am.AddPIDSessionMapping(sid, &SessionInfo{SessionID: "sid-owner"})
						}
						wantOwner, _ := releaseSnapshotOwner(am.pidToSessionMap, sid, true, req.PPID)
						start := func(kind string) net.Conn {
							t.Helper()
							client, agent := net.Pipe()
							t.Cleanup(func() { _ = client.Close() })
							go am.handleSudoRequestWithIdentity(agent, func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
								hidden := func(int) (uint64, bool) { return 0, true }
								binding, closeBinding := bindSudoPeer(pid, func() (int, error) { return -1, unix.ENOPROTOOPT }, hidden)
								defer closeBinding()
								return observeSudoIdentity(pid, parent, binding, sudoProcessView{
									start: hidden, sid: func(int) (int, bool) { return sid, true },
								})
							}, func(int) (int, bool) { return sid, true })
							req.Type = kind
							data, err := json.Marshal(req)
							require.NoError(t, err)
							_, err = client.Write(data)
							require.NoError(t, err)
							return client
						}
						for _, checkFirst := range []bool{false, true} {
							if checkFirst {
								var check IsAlpconResponse
								require.NoError(t, json.NewDecoder(start("check_user")).Decode(&check))
								assert.Equal(t, wantOwner != nil, check.IsAlpconUser)
								assert.Equal(t, block && wantOwner == nil, check.UnmatchedSession)
							}
							before := len(server.recorded())
							conn := start("sudo_approval")
							synctest.Wait()
							posts := server.recorded()
							var verdict chan error
							wantAllow := !block
							if wantOwner == nil {
								require.Len(t, posts, before)
							} else {
								require.Len(t, posts, before+1)
								post := posts[before]
								assert.Equal(t, "/api/websh/sessions/"+wantOwner.SessionID+"/sudo-approval/", post.path)
								assert.Equal(t, wantOwner.SessionID, post.body["session_id"])
								assert.NotContains(t, post.body, "command_id")
								reply := serverVerdict(req, allow, "")
								reply.SessionID = wantOwner.SessionID
								reply.ApprovalNonce, _ = post.body["approval_nonce"].(string)
								verdict = make(chan error, 1)
								go func() { verdict <- am.HandleSudoApprovalResponse(reply) }()
								wantAllow = allow
							}
							var approval SudoApprovalResponse
							require.NoError(t, json.NewDecoder(conn).Decode(&approval))
							assert.Equal(t, wantAllow, approval.Approved)
							if verdict != nil {
								require.NoError(t, <-verdict)
							}
						}
					})
				})
			}
		}
	}
}

func assertPackageSudoDenial(t *testing.T, approval SudoApprovalResponse) {
	t.Helper()
	const message = "sudo for this account works only in Alpacon; use Websh or an Alpacon command"
	assert.False(t, approval.Approved)
	assert.Equal(t, message, approval.Reason)
	assert.Equal(t, message+". See https://docs.alpacax.com/use/work-sessions/terminal/troubleshoot-sudo/", approval.Hint)
	assert.LessOrEqual(t, len(approval.Hint), 256)
	assert.Empty(t, approval.ErrorCode)
}

func TestLocalSudoGrantDecision(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		t.Run("stopped="+strconv.FormatBool(stopped), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				am := newTestAuthManager()
				am.sudoStopped = stopped
				only, reason := true, "fixture"
				calls := 0
				resolve := func(pid, parent int, _ sudoPeerBinding) sudoIdentity {
					return observeSudoIdentity(pid, parent, sudoPeerBinding{state: func() sudoPeerState { return sudoPeerLive }}, sudoProcessView{
						start:  func(int) (uint64, bool) { return 42, false },
						sid:    func(int) (int, bool) { return pid, true },
						parent: func(int) (int, bool) { return 1, true },
						group:  func(int) string { return "" },
						uid:    func(int) string { return "1001" },
						onlyAlpaconGrant: func(peer int, uid string) (bool, string) {
							assert.Equal(t, 900, peer)
							assert.Equal(t, "1001", uid)
							if assert.True(t, am.mu.TryLock(), "read local policy outside the session lock") {
								am.mu.Unlock()
							}
							calls++
							return only, reason
						},
					})
				}
				exchange := func(kind string, response any) {
					client, agent := net.Pipe()
					defer func() { _ = client.Close() }()
					go am.handleSudoRequestWithIdentity(agent, resolve)
					req := SudoApprovalRequest{Type: kind, PID: 900, PPID: 1, RequestID: "900", Username: "root"}
					require.NoError(t, json.NewEncoder(client).Encode(req))
					require.NoError(t, json.NewDecoder(client).Decode(response))
				}
				for _, only = range []bool{true, false} {
					var check IsAlpconResponse
					exchange("check_user", &check)
					assert.False(t, check.IsAlpconUser)
					assert.Equal(t, only, check.UnmatchedSession)
					assert.False(t, check.SSSDUnconfigured)
					var approval SudoApprovalResponse
					exchange("sudo_approval", &approval)
					assert.Equal(t, !only, approval.Approved)
					if only {
						assertPackageSudoDenial(t, approval)
					} else {
						assert.Empty(t, approval.Hint)
					}
				}
				only, reason = true, "only the Alpacon grant with SSSD unconfigured"
				var unconfigured IsAlpconResponse
				exchange("check_user", &unconfigured)
				assert.False(t, unconfigured.IsAlpconUser)
				assert.True(t, unconfigured.UnmatchedSession)
				assert.True(t, unconfigured.SSSDUnconfigured)
				var approval SudoApprovalResponse
				exchange("sudo_approval", &approval)
				const message = "This host's SSSD isn't configured, so only local sudo rules apply. Ask an admin to grant sudo locally, or use Websh"
				assert.False(t, approval.Approved)
				assert.Equal(t, message, approval.Reason)
				assert.Equal(t, message+". See https://docs.alpacax.com/use/work-sessions/terminal/troubleshoot-sudo/", approval.Hint)
				assert.LessOrEqual(t, len(approval.Hint), 256)
				assert.Empty(t, approval.ErrorCode)

				am.UpdateBlockLocalSudo(true)
				var denial SudoApprovalResponse
				exchange("sudo_approval", &denial)
				assert.False(t, denial.Approved)
				assert.Equal(t, "No Authority", denial.Reason)
				assert.Empty(t, denial.Hint)
				var blocked IsAlpconResponse
				exchange("check_user", &blocked)
				assert.True(t, blocked.UnmatchedSession)
				assert.False(t, blocked.SSSDUnconfigured)
				am.AddPIDSessionMapping(900, &SessionInfo{Kind: TrackerKindWebsh, SessionID: holdTestSession, Username: "other"})
				var tracked IsAlpconResponse
				exchange("check_user", &tracked)
				assert.True(t, tracked.IsAlpconUser)
				assert.False(t, tracked.UnmatchedSession)
				assert.False(t, tracked.SSSDUnconfigured)
				assert.Equal(t, 6, calls)
			})
		})
	}
}

func TestLocalSudoRequiresStablePeer(t *testing.T) {
	live := true
	checks := 0
	id := sudoIdentity{pid: 900, processUID: "1001", validate: func() bool { return live },
		process: sudoProcessView{onlyAlpaconGrant: func(int, string) (bool, string) {
			checks++
			live = false
			return true, "fixture"
		}}}
	assert.Empty(t, id.packageSudoDenial())
	assert.Equal(t, 1, checks)
	assert.Empty(t, id.packageSudoDenial())
	assert.Equal(t, 1, checks)
}

func TestSudoDetachedWebshDescendant(t *testing.T) {
	const service = "/system.slice/alpamon.service"
	for _, tc := range []struct {
		name, service, group string
		hostGrant, allow     bool
	}{
		{"su in a user slice", service, "/user.slice/user-1001.slice", false, false},
		{"su with host grant", service, "/user.slice/user-1001.slice", true, true},
		{"new session without group evidence", "", "", false, false},
		{"new session with host grant", "", "", true, true},
		{"new session in the service", service, service, false, false},
		{"service evidence still refuses a host grant", service, service, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := &fakeAlpacon{approvalBody: "{}"}
				am := newHoldTestManager(t, srv)
				am.systemdGroup = tc.service
				am.pidToSessionMap[holdTestPPID].groupPath = service
				const parent = 810
				req := holdTestRequest("900", false)
				req.PPID = parent
				reads := 0
				resolve := func(pid, ppid int, _ sudoPeerBinding) sudoIdentity {
					return observeSudoIdentity(pid, ppid, sudoPeerBinding{state: func() sudoPeerState { return sudoPeerLive }}, sudoProcessView{
						unified: tc.service != "",
						start:   func(int) (uint64, bool) { return 42, false },
						sid:     func(int) (int, bool) { return parent, true },
						parent: func(p int) (int, bool) {
							switch p {
							case pid:
								return parent, true
							case parent:
								return holdTestPPID, true
							}
							return 1, true
						},
						group:            func(int) string { return tc.group },
						uid:              func(int) string { return "1001" },
						onlyAlpaconGrant: func(int, string) (bool, string) { reads++; return !tc.hostGrant, "fixture" },
					})
				}
				exchange := func(kind string, response any) {
					client, agent := net.Pipe()
					defer func() { _ = client.Close() }()
					go am.handleSudoRequestWithIdentity(agent, resolve)
					request := req
					request.Type = kind
					require.NoError(t, json.NewEncoder(client).Encode(request))
					require.NoError(t, json.NewDecoder(client).Decode(response))
				}
				var check IsAlpconResponse
				exchange("check_user", &check)
				assert.False(t, check.IsAlpconUser)
				assert.Equal(t, !tc.allow, check.UnmatchedSession)
				var approval SudoApprovalResponse
				exchange("sudo_approval", &approval)
				assert.Equal(t, tc.allow, approval.Approved)
				if tc.group == service {
					assert.Equal(t, "No Authority", approval.Reason)
					assert.Empty(t, approval.Hint)
				} else if !tc.allow {
					assertPackageSudoDenial(t, approval)
				}
				assert.Empty(t, srv.recorded())
				if tc.group == service {
					assert.Zero(t, reads)
				} else {
					assert.Equal(t, 2, reads)
				}
			})
		})
	}
}

func TestLocalSudoLogLevel(t *testing.T) {
	var logs bytes.Buffer
	old := log.Logger
	log.Logger = zerolog.New(&logs).Level(zerolog.DebugLevel)
	t.Cleanup(func() { log.Logger = old })
	for _, tc := range []struct {
		reason, level string
		deny          bool
	}{
		{"outside the alpacon group", "debug", false},
		{"possible host grant", "info", false},
		{"incomplete sudoers files", "info", false},
		{"only the Alpacon grant", "info", true},
	} {
		logs.Reset()
		id := sudoIdentity{pid: 900, processUID: "1001", validate: func() bool { return true },
			process: sudoProcessView{onlyAlpaconGrant: func(int, string) (bool, string) { return tc.deny, tc.reason }}}
		assert.Equal(t, tc.deny, id.packageSudoDenial() != "")
		var line map[string]any
		require.NoError(t, json.Unmarshal(logs.Bytes(), &line))
		assert.Equal(t, tc.level, line["level"])
		assert.Equal(t, tc.reason, line["reason"])
	}
}
