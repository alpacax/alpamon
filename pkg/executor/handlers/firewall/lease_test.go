package firewall

import (
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/leasetest"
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
