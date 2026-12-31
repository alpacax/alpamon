package firewall

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
)

func TestFirewallHandler_Execute(t *testing.T) {
	// Temporarily enable firewall functionality for this test
	utils.FirewallFunctionalityDisabled = false
	t.Cleanup(func() {
		utils.FirewallFunctionalityDisabled = true
	})

	tests := []struct {
		name     string
		cmd      string
		args     *common.CommandArgs
		wantCode int
		wantErr  bool
	}{
		{
			name: "firewall batch operation",
			cmd:  "firewall",
			args: &common.CommandArgs{
				Operation: "batch",
				ChainName: "INPUT",
				Rules: []common.FirewallRule{
					{
						Protocol: "tcp",
					},
				},
			},
			wantCode: 0,
			wantErr:  false,
		},
		{
			name: "firewall flush operation",
			cmd:  "firewall",
			args: &common.CommandArgs{
				Operation: "flush",
				ChainName: "FORWARD",
			},
			wantCode: 0,
			wantErr:  false,
		},
		{
			name: "firewall delete operation",
			cmd:  "firewall",
			args: &common.CommandArgs{
				Operation: "delete",
				RuleID:    "rule123",
			},
			wantCode: 1, // Delete fails because rule doesn't exist in mock
			wantErr:  true,
		},
		{
			name: "firewall add operation",
			cmd:  "firewall",
			args: &common.CommandArgs{
				Operation: "add",
				ChainName: "OUTPUT",
				Protocol:  "tcp",
				Target:    "ACCEPT",
			},
			wantCode: 0,
			wantErr:  false,
		},
		{
			name: "firewall update operation",
			cmd:  "firewall",
			args: &common.CommandArgs{
				Operation: "update",
				RuleID:    "rule123",
				OldRuleID: "rule122",
			},
			wantCode: 0,
			wantErr:  false,
		},
		{
			name: "firewall unknown operation",
			cmd:  "firewall",
			args: &common.CommandArgs{
				Operation: "unknown",
			},
			wantCode: 1,
			wantErr:  false,
		},
		{
			name:     "firewall-rollback",
			cmd:      "firewall-rollback",
			args:     &common.CommandArgs{},
			wantCode: 1,    // Changed from 0 to 1
			wantErr:  true, // Changed from false to true
		},
		{
			name: "firewall-reorder-chains",
			cmd:  "firewall-reorder-chains",
			args: &common.CommandArgs{
				ChainNames: []string{"INPUT", "OUTPUT", "FORWARD"},
			},
			wantCode: 0,
			wantErr:  false,
		},
		{
			name: "firewall-reorder-rules",
			cmd:  "firewall-reorder-rules",
			args: &common.CommandArgs{
				ChainName: "INPUT",
				Rules: []common.FirewallRule{
					{RuleID: "rule1"},
					{RuleID: "rule2"},
				},
			},
			wantCode: 0,
			wantErr:  false,
		},
		{
			name:     "unknown firewall command",
			cmd:      "firewall-unknown",
			args:     &common.CommandArgs{},
			wantCode: 1,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := common.NewMockCommandExecutor(t)
			handler := NewFirewallHandler(mock)
			ctx := context.Background()

			exitCode, output, err := handler.Execute(ctx, tt.cmd, tt.args)

			assert.Equal(t, tt.wantErr, err != nil, "Execute() error = %v", err)
			assert.Equal(t, tt.wantCode, exitCode)
			// Since these are placeholders, we expect some output for successful operations
			if exitCode == 0 && !tt.wantErr {
				assert.NotEmpty(t, output, "Execute() returned success but no output")
			}
		})
	}
}

func TestFirewallHandler_Validate(t *testing.T) {
	handler := NewFirewallHandler(common.NewMockCommandExecutor(t))

	tests := []struct {
		name    string
		cmd     string
		args    *common.CommandArgs
		wantErr bool
	}{
		{
			name: "firewall valid batch operation",
			cmd:  "firewall",
			args: &common.CommandArgs{
				Operation: "batch",
			},
			wantErr: false,
		},
		{
			name:    "firewall missing operation",
			cmd:     "firewall",
			args:    &common.CommandArgs{},
			wantErr: true,
		},
		{
			name: "firewall invalid operation",
			cmd:  "firewall",
			args: &common.CommandArgs{
				Operation: "invalid",
			},
			wantErr: true,
		},
		{
			name: "firewall update valid rule",
			cmd:  "firewall",
			args: &common.CommandArgs{
				Operation: "update",
				RuleID:    "1",
				Rules: []common.FirewallRule{
					{Protocol: "tcp", PortStart: 80, Target: "ACCEPT"},
				},
			},
			wantErr: false,
		},
		{
			name: "firewall update invalid rule",
			cmd:  "firewall",
			args: &common.CommandArgs{
				Operation: "update",
				RuleID:    "1",
				Rules: []common.FirewallRule{
					{Protocol: "bogus-proto", Source: "not-a-cidr", Target: "ACCEPT"},
				},
			},
			wantErr: true,
		},
		{
			name: "firewall update multiple rules",
			cmd:  "firewall",
			args: &common.CommandArgs{
				Operation: "update",
				RuleID:    "1",
				Rules: []common.FirewallRule{
					{Protocol: "tcp", PortStart: 80, Target: "ACCEPT"},
					{Protocol: "tcp", PortStart: 443, Target: "ACCEPT"},
				},
			},
			wantErr: true,
		},
		{
			name: "firewall update without rules",
			cmd:  "firewall",
			args: &common.CommandArgs{
				Operation: "update",
				RuleID:    "1",
			},
			wantErr: false,
		},
		{
			name:    "firewall-rollback valid",
			cmd:     "firewall-rollback",
			args:    &common.CommandArgs{},
			wantErr: false,
		},
		{
			name: "firewall-reorder-chains valid",
			cmd:  "firewall-reorder-chains",
			args: &common.CommandArgs{
				ChainNames: []string{"INPUT", "OUTPUT"},
			},
			wantErr: false,
		},
		{
			name:    "firewall-reorder-chains missing chains",
			cmd:     "firewall-reorder-chains",
			args:    &common.CommandArgs{},
			wantErr: true,
		},
		{
			name: "firewall-reorder-rules valid",
			cmd:  "firewall-reorder-rules",
			args: &common.CommandArgs{
				ChainName: "INPUT",
			},
			wantErr: false,
		},
		{
			name:    "firewall-reorder-rules missing chain",
			cmd:     "firewall-reorder-rules",
			args:    &common.CommandArgs{},
			wantErr: true,
		},
		{
			name:    "unknown command",
			cmd:     "unknown",
			args:    &common.CommandArgs{},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handler.Validate(tt.cmd, tt.args)
			assert.Equal(t, tt.wantErr, err != nil, "Validate() error = %v", err)
		})
	}
}

func TestFirewallHandler_BatchOperation(t *testing.T) {
	handler := NewFirewallHandler(common.NewMockCommandExecutor(t))
	ctx := context.Background()

	// Test with empty rules
	args := &common.CommandArgs{
		Operation: "batch",
		ChainName: "INPUT",
		Rules:     []common.FirewallRule{},
	}

	exitCode, output, err := handler.Execute(ctx, "firewall", args)

	assert.NoError(t, err)
	assert.Equal(t, 0, exitCode)
	assert.NotEmpty(t, output, "Execute() returned no output")

	// Test with multiple rules
	args = &common.CommandArgs{
		Operation: "batch",
		ChainName: "INPUT",
		Rules: []common.FirewallRule{
			{
				Protocol: "tcp",
				Target:   "ACCEPT",
			},
			{
				Protocol: "tcp",
				Target:   "ACCEPT",
			},
		},
	}

	exitCode, output, err = handler.Execute(ctx, "firewall", args)

	assert.NoError(t, err)
	assert.Equal(t, 0, exitCode)
	assert.NotEmpty(t, output, "Execute() returned no output")
}

// SLES 12 and Leap 42 ship SuSEfirewall2 rather than firewalld. It owns the
// iptables ruleset and regenerates it on reload, so rules Alpacon writes behind
// its back vanish without an error.
func TestFirewallDetector_SuSEfirewall2DisablesManagement(t *testing.T) {
	orig := hasSystemd
	hasSystemd = func() bool { return true }
	t.Cleanup(func() { hasSystemd = orig })

	mockExec := common.NewMockCommandExecutor(t)
	mockExec.SetResult("systemctl is-active SuSEfirewall2", 0, "active", nil)

	result := NewFirewallDetector(mockExec).Detect(context.Background())

	assert.Equal(t, HighLevelSuSEfirewall2, result.HighLevel)
	assert.True(t, result.Disabled, "an active high-level firewall must disable Alpacon firewall management")
	assert.Equal(t, BackendNone, result.Backend, "expected no backend")
}

func TestADetectionThatCouldNotStartIsNotRemembered(t *testing.T) {
	orig := hasSystemd
	hasSystemd = func() bool { return false }
	t.Cleanup(func() { hasSystemd = orig })

	lease := &agentlease.Lease{}
	lease.Protect()
	ended := agentlease.WithGrant(t.Context(), lease.Install("", "first", "1", agentlease.Now().Add(time.Minute)))
	live := agentlease.WithGrant(t.Context(), lease.Install("", "second", "2", agentlease.Now().Add(time.Minute)))

	mockExec := common.NewMockCommandExecutor(t)
	detector := NewFirewallDetector(mockExec)
	for _, probe := range []string{"ufw status", "firewall-cmd --state", "iptables-save", "iptables -S", "which nft"} {
		mockExec.SetResult(probe, 1, "", agentlease.ErrEnded)
	}
	assert.Equal(t, BackendNone, detector.Detect(ended).Backend)

	mockExec.SetResult("iptables-save", 0, "-A INPUT -j ACCEPT", nil)
	assert.Equal(t, BackendIptables, detector.Detect(live).Backend)
	assert.Same(t, detector.GetResult(), detector.Detect(live))
}

func TestAnUpdateReportsAFailedDeletion(t *testing.T) {
	rules := []common.FirewallRule{{Protocol: "tcp", PortStart: 443, RuleID: "new", Chain: "INPUT"}}
	backends := map[string][3]string{ // how each lists, deletes and adds a rule
		"iptables": {"iptables -L INPUT --line-numbers -n -v", "iptables -D INPUT 1",
			"iptables -A INPUT -p tcp --dport 443 -j ACCEPT -m comment --comment rule_id:new"},
		"nftables": {"nft -a list chain inet filter INPUT", "nft delete rule inet filter INPUT handle 1",
			`nft add rule inet filter INPUT meta l4proto tcp tcp dport 443 accept comment "rule_id:new"`},
	}
	const updated, addFailed, deleteFailed = "Successfully updated rule 'new'", "Failed to add updated rule: ", "failed to delete rule 'old': "
	for name, tc := range map[string]struct {
		rules                           []common.FirewallRule
		absent, listOK, deleteOK, addOK bool
		code                            int
		want                            []string
	}{
		"deleted":                        {nil, false, true, true, true, 0, []string{updated}},
		"replaced":                       {rules, false, true, true, true, 0, []string{updated}},
		"replaced, but absent before":    {rules, true, true, true, true, 0, []string{updated}},
		"only deletes, absent":           {nil, true, true, true, true, 0, []string{updated}},
		"only deletes, rules not listed": {nil, false, false, true, true, 1, []string{"Failed to update rule 'new': " + deleteFailed, "refused"}},
		"only deletes, deletion fails":   {nil, false, true, false, true, 1, []string{"Failed to update rule 'new': " + deleteFailed, "refused"}},
		"not added, rules not listed":    {rules, false, false, true, true, 1, []string{"Failed to update rule 'new': " + deleteFailed, "refused"}},
		"not added, deletion fails":      {rules, false, true, false, true, 1, []string{"Failed to update rule 'new': " + deleteFailed, "refused"}},
		"deleted, addition fails":        {rules, false, true, true, false, 1, []string{addFailed, "refused"}},
	} {
		for backend, lines := range backends {
			t.Run(name+", "+backend, func(t *testing.T) {
				mock := common.NewMockCommandExecutor(t)
				set := func(line string, ok bool, output string) {
					if ok {
						mock.SetResult(line, 0, output, nil)
					} else {
						mock.SetResult(line, 1, "refused", nil)
					}
				}
				listed := "1 ACCEPT old # handle 1"
				if tc.absent {
					listed = ""
				}
				set(lines[0], tc.listOK, listed)
				set(lines[1], tc.deleteOK, "")
				set(lines[2], tc.addOK, "")
				h := NewFirewallHandler(mock)
				h.backend = NewIptablesBackend(mock)
				if backend == "nftables" {
					h.backend = NewNftablesBackend(mock)
				}
				h.backup = NewBackupManager(h.backend)
				code, output, err := h.handleUpdateOperation(t.Context(), &common.CommandArgs{RuleID: "new", OldRuleID: "old", ChainName: "INPUT", Rules: tc.rules})
				assert.Equal(t, tc.code, code, output)
				assert.Equal(t, tc.code != 0, err != nil)
				for _, want := range tc.want {
					assert.Contains(t, output, want)
				}
				added := slices.ContainsFunc(mock.GetExecutedCommands(), func(c common.ExecutedCommand) bool {
					return c.Name+" "+strings.Join(c.Args, " ") == lines[2]
				})
				assert.Equal(t, tc.rules != nil && tc.listOK && tc.deleteOK, added)
			})
		}
	}
}
