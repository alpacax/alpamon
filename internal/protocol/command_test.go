package protocol

import (
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParseCommandData_PackageProxy verifies that the optional package_proxy
// field in the upgrade command payload is parsed and mapped into CommandArgs.
func TestParseCommandData_PackageProxy(t *testing.T) {
	cmd := &Command{
		ID:    "test-123",
		Shell: "internal",
		Line:  "upgrade",
		Data:  `{"package_proxy": "http://proxy.internal:3128"}`,
	}

	data, err := cmd.ParseCommandData()
	require.NoError(t, err)
	assert.Equal(t, "http://proxy.internal:3128", data.PackageProxy)

	args := data.ToArgs()
	assert.Equal(t, "http://proxy.internal:3128", args.PackageProxy)
}

// TestParseCommandData_PackageProxyAbsent pins backward compatibility: older
// servers omit package_proxy (or send no data at all) and the field must
// resolve to empty without error.
func TestParseCommandData_PackageProxyAbsent(t *testing.T) {
	for name, data := range map[string]string{
		"empty data":  "",
		"other field": `{"session_id": "sess-456"}`,
	} {
		t.Run(name, func(t *testing.T) {
			cmd := &Command{Shell: "internal", Line: "upgrade", Data: data}

			parsed, err := cmd.ParseCommandData()
			require.NoError(t, err)
			assert.Empty(t, parsed.PackageProxy)
			assert.Empty(t, parsed.ToArgs().PackageProxy)
		})
	}
}

// TestParseCommandData_BatchRuleFields pins the batch rule conversion, which is
// the only place a firewall rule field is converted: the handler reads nothing
// off CommandArgs but ChainName, ChainNames, OldRuleID, Operation, RuleID and
// Rules. Every field is asserted at once so a future drop fails here whichever
// field it is. dports matters most: dropping it installs a rule with no port
// match at all, which opens every port on the protocol instead of the two the
// console shows.
func TestParseCommandData_BatchRuleFields(t *testing.T) {
	cmd := &Command{
		ID:    "fw-batch-1",
		Shell: "internal",
		Line:  "batch",
		Data: `{"chain_name": "ALPACON_INPUT", "operation": "batch", "rules": [
			{
				"chain_name": "ALPACON_INPUT", "method": "insert", "chain": "INPUT",
				"protocol": "tcp", "port_start": 8000, "port_end": 8010,
				"dports": [80, 443], "icmp_type": "echo-request",
				"source": "10.0.0.0/8", "destination": "192.168.0.1",
				"target": "ACCEPT", "description": "web", "priority": 10,
				"rule_type": "alpacon", "rule_id": "rule-1", "old_rule_id": "rule-0",
				"operation": "add"
			},
			{"chain": "INPUT", "protocol": "tcp", "port_start": 8000, "port_end": 8010, "target": "ACCEPT"}
		]}`,
	}

	data, err := cmd.ParseCommandData()
	require.NoError(t, err)

	args := data.ToArgs()
	require.Len(t, args.Rules, 2)

	assert.Equal(t, common.FirewallRule{
		ChainName:   "ALPACON_INPUT",
		Method:      "insert",
		Chain:       "INPUT",
		Protocol:    "tcp",
		PortStart:   8000,
		PortEnd:     8010,
		DPorts:      []int{80, 443},
		ICMPType:    "echo-request",
		Source:      "10.0.0.0/8",
		Destination: "192.168.0.1",
		Target:      "ACCEPT",
		Description: "web",
		Priority:    10,
		RuleType:    "alpacon",
		RuleID:      "rule-1",
		OldRuleID:   "rule-0",
		Operation:   "add",
	}, args.Rules[0])

	// A dports rule must not contaminate a neighbouring range rule.
	assert.Empty(t, args.Rules[1].DPorts)
	assert.Equal(t, 8000, args.Rules[1].PortStart)
	assert.Equal(t, 8010, args.Rules[1].PortEnd)
}

// TestParseCommandData_BatchRuleDPortsAsStrings covers senders that emit dports
// as strings rather than numbers, which the snapshot-restore payload does. Its
// elements can carry a leading space: the server stores dports verbatim, so a
// rule entered as "80, 443" is split into ["80", " 443"] on restore.
func TestParseCommandData_BatchRuleDPortsAsStrings(t *testing.T) {
	cmd := &Command{
		ID:    "fw-batch-2",
		Shell: "internal",
		Line:  "batch",
		Data: `{"chain_name": "ALPACON_INPUT", "operation": "batch", "rules": [
			{"chain": "INPUT", "protocol": "tcp", "dports": ["80", "443"], "target": "ACCEPT"},
			{"chain": "INPUT", "protocol": "tcp", "dports": ["80", "not-a-port"], "target": "ACCEPT"},
			{"chain": "INPUT", "protocol": "tcp", "dports": ["80", " 443"], "target": "ACCEPT"}
		]}`,
	}

	data, err := cmd.ParseCommandData()
	require.NoError(t, err)

	args := data.ToArgs()
	require.Len(t, args.Rules, 3)

	assert.Equal(t, []int{80, 443}, args.Rules[0].DPorts)
	assert.Equal(t, []int{80}, args.Rules[1].DPorts)
	assert.Equal(t, []int{80, 443}, args.Rules[2].DPorts)
}

// TestParseCommandData_PinnedUpgrade maps every pinned upgrade field.
func TestParseCommandData_PinnedUpgrade(t *testing.T) {
	cmd := &Command{Shell: "internal", Line: "upgrade", Data: `{
		"target_version": "2.5.0",
		"artifact_url": "https://example.com/a.tar.gz",
		"artifact_digest": "sha256:abc",
		"checksums_url": "https://example.com/sums",
		"signature_url": "https://example.com/sums.sig",
		"attempt_id": "att-1",
		"health_grace_seconds": 120,
		"package_proxy": "http://proxy.internal:3128"
	}`}

	parsed, err := cmd.ParseCommandData()
	require.NoError(t, err)
	args := parsed.ToArgs()
	require.NotNil(t, args.Upgrade)
	assert.Equal(t, common.UpgradeTarget{
		TargetVersion:     "2.5.0",
		ArtifactURL:       "https://example.com/a.tar.gz",
		ArtifactDigest:    "sha256:abc",
		ChecksumsURL:      "https://example.com/sums",
		SignatureURL:      "https://example.com/sums.sig",
		AttemptID:         "att-1",
		HealthGracePeriod: 120 * time.Second,
	}, *args.Upgrade)
	assert.Equal(t, "http://proxy.internal:3128", args.PackageProxy)
}

// TestParseCommandData_NoTargetKeepsLegacyUpgrade pins backward compatibility:
// without target_version there is no pinned target, even when other pinned
// fields are present, so the handler takes the legacy path.
func TestParseCommandData_NoTargetKeepsLegacyUpgrade(t *testing.T) {
	for name, data := range map[string]string{
		"empty data":            "",
		"older server":          `{"package_proxy": "http://proxy.internal:3128"}`,
		"fields without target": `{"attempt_id": "att-1", "artifact_url": "https://example.com/a.tar.gz"}`,
		"empty target":          `{"target_version": ""}`,
	} {
		t.Run(name, func(t *testing.T) {
			cmd := &Command{Shell: "internal", Line: "upgrade", Data: data}
			parsed, err := cmd.ParseCommandData()
			require.NoError(t, err)
			assert.Nil(t, parsed.ToArgs().Upgrade)
		})
	}
}

// TestParseCommandData_ManagedGroupnames pins the signal moduser branches on:
// an absent managed_groupnames must stay nil (legacy whole-list replace), and
// an empty list must stay non-nil (reconcile mode with nothing managed).
func TestParseCommandData_ManagedGroupnames(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		wantNil bool
		want    []string
	}{
		{name: "absent", data: `{"groupnames": ["alpacon"]}`, wantNil: true},
		{name: "empty", data: `{"groupnames": ["alpacon"], "managed_groupnames": []}`, want: []string{}},
		{name: "listed", data: `{"groupnames": ["alpacon"], "managed_groupnames": ["alpacon", "devs"]}`, want: []string{"alpacon", "devs"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := &Command{Shell: "internal", Line: "moduser testuser", Data: tt.data}

			parsed, err := cmd.ParseCommandData()
			require.NoError(t, err)
			args := parsed.ToArgs()
			if tt.wantNil {
				assert.Nil(t, args.ManagedGroupnames)
				return
			}
			require.NotNil(t, args.ManagedGroupnames)
			assert.Equal(t, tt.want, args.ManagedGroupnames)
		})
	}
}

func TestAccountLockUIDPresence(t *testing.T) {
	for _, tc := range []struct {
		name, data       string
		uid              uint64
		present, invalid bool
	}{
		{"omitted", `{"username":"deploy"}`, 0, false, false},
		{"zero", `{"username":"deploy","uid":0}`, 0, true, false},
		{"case-insensitive zero", `{"username":"deploy","UID":0}`, 0, true, false},
		{"uid", `{"username":"deploy","uid":1001}`, 1001, true, false},
		{"negative", `{"username":"deploy","uid":-1}`, 0, false, true},
		{"fraction", `{"username":"deploy","uid":1.5}`, 0, false, true},
		{"null", `{"username":"deploy","uid":null}`, 0, false, false},
		{"string", `{"username":"deploy","uid":"1001"}`, 0, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := (&Command{Data: tc.data}).ParseCommandData()
			if tc.invalid {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.uid, data.ToArgs().UID)
			assert.Equal(t, tc.present, data.ToArgs().LockUID.Present)
		})
	}
}

func TestNullUIDPreservesCommandParsing(t *testing.T) {
	for _, line := range []string{"adduser", "moduser", "deluser", "lockuser", "unlockuser"} {
		t.Run(line, func(t *testing.T) {
			data, err := (&Command{Line: line, Data: `{"username":"deploy","uid":null,"gid":1001}`}).ParseCommandData()
			require.NoError(t, err)
			args := data.ToArgs()
			assert.Zero(t, args.UID)
			assert.False(t, args.LockUID.Present)
			assert.Equal(t, uint64(1001), args.GID)
			assert.Equal(t, "deploy", args.Username)
		})
	}
}

// Other commands' arguments are unaffected by the lock uid type.
func TestCommandPayloadsPreserveArguments(t *testing.T) {
	archive := "archive"
	for _, tc := range []struct {
		name, payload string
		want          common.CommandArgs
	}{
		{"shell", `{"session_id":"s1","url":"https://example.com/run"}`, common.CommandArgs{SessionID: "s1", URL: "https://example.com/run"}},
		{"upload content", `{"username":"deploy","type":"file","path":"/home/deploy/a","content":"YmluYXJ5AA==","allow_overwrite":true,"allow_unzip":true,"use_blob":true}`, common.CommandArgs{Username: "deploy", Type: "file", Path: "/home/deploy/a", Content: "YmluYXJ5AA==", AllowOverwrite: true, AllowUnzip: true, UseBlob: true}},
		{"upload files", `{"files":[{"username":"deploy","groupname":"users","type":"file","content":"YWJj","path":"/tmp/a","allow_overwrite":true,"allow_unzip":false,"url":"https://example.com/a"},{"type":"directory","path":"/tmp/b"}],"paths":["/tmp/a","/tmp/b"]}`, common.CommandArgs{Paths: []string{"/tmp/a", "/tmp/b"}, Files: []common.File{{Username: "deploy", Groupname: "users", Type: "file", Content: "YWJj", Path: "/tmp/a", AllowOverwrite: true, URL: "https://example.com/a"}, {Type: "directory", Path: "/tmp/b"}}}},
		{"upload in parts", `{"paths":["/tmp/a"],"use_blob":true,"multipart":true,"multipart_threshold":104857600}`, common.CommandArgs{Paths: []string{"/tmp/a"}, UseBlob: true, Multipart: common.Multipart{InParts: true, MultipartThreshold: 100 << 20}}},
		{"file stored in parts", `{"type":"url","multipart":true,"declared_size":50000000000,"part_size":16777216,"parts_sha256":"digest-2981"}`, common.CommandArgs{Type: "url", Multipart: common.Multipart{InParts: true, DeclaredSize: 50_000_000_000, PartSize: 16 << 20, PartsSHA256: "digest-2981"}}},
		{"files stored in parts", `{"files":[{"path":"/tmp/a","multipart":true,"declared_size":6000000000,"part_size":16777216,"parts_sha256":"digest-358"},{"path":"/tmp/b"}]}`, common.CommandArgs{Files: []common.File{{Path: "/tmp/a", Multipart: common.Multipart{InParts: true, DeclaredSize: 6_000_000_000, PartSize: 16 << 20, PartsSHA256: "digest-358"}}, {Path: "/tmp/b"}}}},
		{"adduser", `{"username":"deploy","uid":1001,"gid":1002,"comment":"Developer","home_directory":"/home/deploy","home_directory_permission":"0700","shell":"/bin/sh","groupname":"users","groups":[1002,1003],"is_service_account":true}`, common.CommandArgs{Username: "deploy", UID: 1001, LockUID: common.OptionalUint64{Value: 1001, Present: true}, GID: 1002, Comment: "Developer", HomeDirectory: "/home/deploy", HomeDirectoryPermission: "0700", Shell: "/bin/sh", Groupname: "users", Groups: []uint64{1002, 1003}, IsServiceAccount: true}},
		{"moduser", `{"username":"deploy","groupnames":["users","devs"],"managed_groupnames":[],"comment":"Developer"}`, common.CommandArgs{Username: "deploy", Groupnames: []string{"users", "devs"}, ManagedGroupnames: []string{}, Comment: "Developer"}},
		{"deluser", `{"username":"deploy","purge_home":false}`, common.CommandArgs{Username: "deploy"}},
		{"deluser", `{"username":"deploy","purge_home":true}`, common.CommandArgs{Username: "deploy", PurgeHomeDirectory: true}},
		{"deluser archive", `{"username":"deploy","home":"archive","archive_to":"/home/deleted_users/deploy_2026-11-20T01:02:03Z"}`, common.CommandArgs{Username: "deploy", Home: &archive, ArchiveTo: "/home/deleted_users/deploy_2026-11-20T01:02:03Z"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := (&Command{Data: tc.payload}).ParseCommandData()
			require.NoError(t, err)
			assert.Equal(t, tc.want, *parsed.ToArgs())
		})
	}
}
