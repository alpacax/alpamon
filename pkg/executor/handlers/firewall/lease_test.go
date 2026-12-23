package firewall

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/leasetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTheEndOfTheConnectionStopsOnlyUnstartedCommands(t *testing.T) {
	previous := hasSystemd
	hasSystemd = func() bool { return true }
	t.Cleanup(func() { hasSystemd = previous })
	previousDir := restoreDir
	restoreDir = t.TempDir()
	t.Cleanup(func() { restoreDir = previousDir })

	rule := common.FirewallRule{Protocol: "tcp", PortStart: 443, RuleID: "rule-1", Chain: "INPUT"}
	other := common.FirewallRule{Protocol: "tcp", PortStart: 80, RuleID: "rule-2", Chain: "INPUT"}
	rules := []common.FirewallRule{rule, other}
	results := map[string]map[string]string{ // an empty output is a failure
		"iptables": {
			"iptables-save":                          "-A INPUT -j ACCEPT",
			"iptables -L INPUT --line-numbers -n -v": "1 0 0 ACCEPT /* rule-1 */",
			"iptables -L INPUT --line-numbers -n":    "1 web all\n2 db all",
		},
		"nftables": {
			"iptables-save":                       "*filter",
			"nft -a list chain inet filter INPUT": "accept comment \"rule-1\" # handle 4\njump web # handle 5\njump db # handle 6",
		},
		"nftables without iptables-save": {
			"iptables-save":                       "",
			"nft -a list chain inet filter INPUT": "accept comment \"rule-1\" # handle 4\njump web # handle 5\njump db # handle 6",
		},
	}
	var cases []leasetest.Case
	for _, tc := range []struct {
		name    string
		command common.CommandType
		args    common.CommandArgs
		backup  bool
	}{
		{"batch", common.FirewallCmd, common.CommandArgs{Operation: "batch", ChainName: "INPUT", Rules: rules}, false},
		{"flush", common.FirewallCmd, common.CommandArgs{Operation: "flush", ChainName: "INPUT"}, false},
		{"delete", common.FirewallCmd, common.CommandArgs{Operation: "delete", ChainName: "INPUT", RuleID: "rule-1"}, false},
		{"add", common.FirewallCmd, common.CommandArgs{Operation: "add", ChainName: "INPUT", Rules: rules}, false},
		{"update", common.FirewallCmd, common.CommandArgs{Operation: "update", ChainName: "INPUT", RuleID: "rule-1", Rules: rules[:1]}, false},
		{"update without a new rule", common.FirewallCmd, common.CommandArgs{Operation: "update", ChainName: "INPUT", RuleID: "rule-1"}, false},
		{"after a change", common.FirewallRollback, common.CommandArgs{}, true},
		{"chains", common.FirewallReorderChains, common.CommandArgs{ChainNames: []string{"db", "web"}}, false},
		{"rules", common.FirewallReorderRules, common.CommandArgs{ChainName: "INPUT", Rules: rules}, false},
	} {
		for backend, outputs := range results {
			cases = append(cases, leasetest.Case{Name: tc.name + ", " + backend, Command: tc.command,
				Setup: func(t *testing.T, executor *leasetest.Executor) leasetest.Run {
					mock := common.NewMockCommandExecutor(t)
					for _, inactive := range []string{"systemctl is-active ufw", "ufw status", "systemctl is-active firewalld",
						"firewall-cmd --state", "systemctl is-active SuSEfirewall2"} {
						mock.SetResult(inactive, 1, "inactive", nil)
					}
					for line, output := range outputs {
						mock.SetResult(line, map[bool]int{true: 1}[output == ""], output, nil)
					}
					executor.Next = mock
					h := NewFirewallHandler(executor)
					if tc.backup {
						code, output, err := h.Execute(t.Context(), "firewall", &common.CommandArgs{Operation: "flush", ChainName: "INPUT"})
						require.NoError(t, err)
						require.Zero(t, code, output)
					}
					args := tc.args
					return leasetest.Run{Handler: h, Args: &args, State: func() []string {
						return leasetest.Files(t, restoreDir)
					}}
				}})
		}
	}
	leasetest.Check(t, NewFirewallHandler(nil), nil, cases)
}

// fakeFirewall holds its rules as text, to which every change adds its command line.
type fakeFirewall struct {
	*common.MockCommandExecutor
	backend  string
	rules    string
	launched func()
	hidden   bool // its chains cannot be listed
}

func (f *fakeFirewall) RunWithTimeout(ctx context.Context, _ time.Duration, name string, args ...string) (int, string, error) {
	return f.RunAsUser(ctx, "root", name, args...)
}

func (f *fakeFirewall) RunAsUser(ctx context.Context, _, name string, args ...string) (int, string, error) {
	if err := agentlease.CheckStart(ctx); err != nil {
		return 1, err.Error(), err
	}
	agentlease.Started(ctx)
	defer f.launched()
	line := strings.Join(append([]string{name}, args...), " ")
	switch {
	case name == "systemctl", name == "ufw", name == "firewall-cmd":
		return 1, "inactive", nil
	case line == "iptables-save" && f.backend == "nftables":
		return 0, "*filter", nil
	case line == "iptables-save", line == "nft list ruleset":
		return 0, f.rules, nil
	case f.hidden && (strings.HasPrefix(line, "iptables -L") || strings.HasPrefix(line, "nft -a list")):
		return 1, "refused", nil
	case strings.HasPrefix(line, "iptables -L"):
		return 0, "1 web all rule-1\n2 db all", nil
	case strings.HasPrefix(line, "nft -a list"):
		return 0, "jump web rule-1 # handle 5\njump db # handle 6", nil
	case name == "which", line == "nft flush ruleset":
	case name == "iptables-restore", strings.HasPrefix(line, "nft -f"):
		saved, err := os.ReadFile(args[len(args)-1])
		f.rules = string(saved)
		return 0, "", err
	default:
		f.rules += "\n" + line
	}
	return 0, "", nil
}

func TestARollbackGoesBackBeforeTheLastCommandThatStarted(t *testing.T) {
	previous := hasSystemd
	hasSystemd = func() bool { return true }
	t.Cleanup(func() { hasSystemd = previous })
	rules := []common.FirewallRule{{Protocol: "tcp", PortStart: 443, RuleID: "rule-2", Chain: "INPUT"}}
	const initial = "-A INPUT -j ACCEPT"

	for _, backend := range []string{"iptables", "nftables"} {
		for name, second := range map[string]struct {
			command string
			args    common.CommandArgs
		}{
			"batch":                {"firewall", common.CommandArgs{Operation: "batch", ChainName: "INPUT", Rules: rules}},
			"flush":                {"firewall", common.CommandArgs{Operation: "flush", ChainName: "INPUT"}},
			"delete":               {"firewall", common.CommandArgs{Operation: "delete", ChainName: "INPUT", RuleID: "rule-1"}},
			"add":                  {"firewall", common.CommandArgs{Operation: "add", ChainName: "INPUT", Rules: rules}},
			"update":               {"firewall", common.CommandArgs{Operation: "update", ChainName: "INPUT", RuleID: "rule-1", Rules: rules}},
			"update, only deletes": {"firewall", common.CommandArgs{Operation: "update", ChainName: "INPUT", RuleID: "rule-1"}},
			"reorder chains":       {"firewall-reorder-chains", common.CommandArgs{ChainNames: []string{"db", "web"}}},
			"reorder rules":        {"firewall-reorder-rules", common.CommandArgs{ChainName: "INPUT", Rules: rules}},
		} {
			t.Run(backend+" "+name, func(t *testing.T) {
				refused := 0
				for end := 0; ; end++ { // launches of the second command until its connection ends
					lease := &agentlease.Lease{}
					lease.Protect()
					connect := func() (context.Context, *agentlease.Grant) {
						grant := lease.Install("", "", "1", agentlease.Now().Add(time.Hour))
						return agentlease.WithGrant(t.Context(), grant), grant
					}
					firewall := &fakeFirewall{MockCommandExecutor: common.NewMockCommandExecutor(t), backend: backend, rules: initial, launched: func() {}}
					h := NewFirewallHandler(firewall)
					ctx, _ := connect()
					code, output, err := h.Execute(ctx, "firewall", &common.CommandArgs{Operation: "flush", ChainName: "first"})
					require.NoError(t, err)
					require.Zero(t, code, output)
					afterFirst := firewall.rules
					require.NotEqual(t, initial, afterFirst)

					ctx, grant := connect()
					launches := 0
					firewall.launched = func() {
						if launches++; launches == end {
							grant.End()
						}
					}
					if end == 0 {
						grant.End()
					}
					args := second.args
					code, output, _ = h.Execute(ctx, second.command, &args)
					firewall.launched = func() {}
					want := initial
					if firewall.rules != afterFirst {
						want = afterFirst
						assert.Zero(t, code, "connection ends after launch %d: %s", end, output)
					} else {
						refused++
						assert.NotZero(t, code, "connection ends after launch %d: %s", end, output)
					}

					ctx, _ = connect()
					code, output, err = h.Execute(ctx, "firewall-rollback", &common.CommandArgs{})
					require.NoError(t, err)
					require.Zero(t, code, output)
					assert.Equal(t, want, firewall.rules, "connection ends after launch %d", end)
					if launches < end {
						break
					}
				}
				assert.GreaterOrEqual(t, refused, 2)
			})
		}
	}
}

func TestAReorderThatFailsBeforeItsFirstChangeUndoesNothing(t *testing.T) {
	previous := hasSystemd
	hasSystemd = func() bool { return true }
	t.Cleanup(func() { hasSystemd = previous })
	for _, backend := range []string{"iptables", "nftables"} {
		lease := &agentlease.Lease{}
		lease.Protect()
		grant := lease.Install("", "", "1", agentlease.Now().Add(time.Hour))
		run := func(h *FirewallHandler, command string, args common.CommandArgs) int {
			code, _, _ := h.Execute(agentlease.WithGrant(t.Context(), grant), command, &args)
			return code
		}
		firewall := &fakeFirewall{MockCommandExecutor: common.NewMockCommandExecutor(t), backend: backend, rules: "first", launched: func() {}}
		h := NewFirewallHandler(firewall)
		require.Zero(t, run(h, "firewall", common.CommandArgs{Operation: "flush", ChainName: "INPUT"}))
		flushed := firewall.rules

		firewall.hidden = true
		require.NotZero(t, run(h, "firewall-reorder-chains", common.CommandArgs{ChainNames: []string{"db", "web"}}))
		assert.Equal(t, flushed, firewall.rules, backend)
		require.Zero(t, run(h, "firewall-rollback", common.CommandArgs{}))
		assert.Equal(t, "first", firewall.rules, backend)
	}
}
