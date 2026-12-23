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

// initialRules show the detection that iptables is in use.
const initialRules = "-A INPUT -j ACCEPT"

// fakeFirewall holds its rules as text, to which every change adds its command line.
type fakeFirewall struct {
	*common.MockCommandExecutor
	backend  string
	rules    string
	launched func()
	hidden   bool   // its chains cannot be listed
	refuses  string // the start of a command line that fails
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
	case f.refuses != "" && strings.HasPrefix(line, f.refuses):
		return 1, "refused", nil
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
					firewall := &fakeFirewall{MockCommandExecutor: common.NewMockCommandExecutor(t), backend: backend, rules: initialRules, launched: func() {}}
					h := NewFirewallHandler(firewall)
					ctx, _ := connect()
					code, output, err := h.Execute(ctx, "firewall", &common.CommandArgs{Operation: "flush", ChainName: "first"})
					require.NoError(t, err)
					require.Zero(t, code, output)
					afterFirst := firewall.rules
					require.NotEqual(t, initialRules, afterFirst)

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
					want := initialRules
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
		firewall := &fakeFirewall{MockCommandExecutor: common.NewMockCommandExecutor(t), backend: backend, rules: initialRules, launched: func() {}}
		h := NewFirewallHandler(firewall)
		require.Zero(t, run(h, "firewall", common.CommandArgs{Operation: "flush", ChainName: "INPUT"}))
		flushed := firewall.rules

		firewall.hidden = true
		require.NotZero(t, run(h, "firewall-reorder-chains", common.CommandArgs{ChainNames: []string{"db", "web"}}))
		assert.Equal(t, flushed, firewall.rules, backend)
		require.Zero(t, run(h, "firewall-rollback", common.CommandArgs{}))
		assert.Equal(t, initialRules, firewall.rules, backend)
	}
}

func TestAReorderThatFailsHalfwayIsUndone(t *testing.T) {
	previous := hasSystemd
	hasSystemd = func() bool { return true }
	t.Cleanup(func() { hasSystemd = previous })
	rules := []common.FirewallRule{{Chain: "INPUT", RuleID: "one"}, {Chain: "INPUT", RuleID: "two", Target: "DROP"}}
	for name, tc := range map[string]struct {
		backend, command, refuses string
		args                      common.CommandArgs
	}{
		"iptables chains": {"iptables", "firewall-reorder-chains", "iptables -A INPUT -j web", common.CommandArgs{ChainNames: []string{"db", "web"}}},
		"nftables chains": {"nftables", "firewall-reorder-chains", "nft add rule inet filter INPUT jump web", common.CommandArgs{ChainNames: []string{"db", "web"}}},
		"iptables rules":  {"iptables", "firewall-reorder-rules", "iptables -A INPUT -j DROP", common.CommandArgs{ChainName: "INPUT", Rules: rules}},
		"nftables rules":  {"nftables", "firewall-reorder-rules", "nft add rule inet filter INPUT drop", common.CommandArgs{ChainName: "INPUT", Rules: rules}},
	} {
		for _, connection := range []string{"without a key", "live", "ended after the first change"} {
			t.Run(name+", "+connection, func(t *testing.T) {
				ctx, end := t.Context(), func() {}
				if connection != "without a key" {
					lease := &agentlease.Lease{}
					lease.Protect()
					grant := lease.Install("", "", "1", agentlease.Now().Add(time.Hour))
					ctx = agentlease.WithGrant(ctx, grant)
					if connection != "live" {
						end = grant.End
					}
				}
				firewall := &fakeFirewall{MockCommandExecutor: common.NewMockCommandExecutor(t), backend: tc.backend, rules: initialRules, refuses: tc.refuses}
				changed := false
				firewall.launched = func() {
					if firewall.rules != initialRules {
						changed = true
						end()
					}
				}
				code, output, err := NewFirewallHandler(firewall).Execute(ctx, tc.command, &tc.args)
				require.Error(t, err)
				assert.NotZero(t, code)
				assert.Contains(t, output, "refused")
				assert.True(t, changed)
				assert.Equal(t, initialRules, firewall.rules)
			})
		}
	}
}

// slowBackend reads its rules when the test sends them.
type slowBackend struct {
	FirewallBackend
	reading  chan struct{}
	rules    chan string
	restored string
}

func (b *slowBackend) Backup(context.Context) (string, error) {
	b.reading <- struct{}{}
	return <-b.rules, nil
}

func (b *slowBackend) Restore(_ context.Context, backup string) error {
	b.restored = backup
	return nil
}

func TestBackupsKeepTheirOrder(t *testing.T) {
	t.Run("the second waits for the first", func(t *testing.T) {
		backend := &slowBackend{reading: make(chan struct{}, 2), rules: make(chan string)}
		manager := NewBackupManager(backend)
		done := make(chan error, 2)
		create := func() { done <- manager.CreateBackup(t.Context()) }
		go create()
		<-backend.reading
		go create()
		time.Sleep(100 * time.Millisecond)
		assert.Empty(t, backend.reading, "the second backup is read during the first")
		backend.rules <- "first"
		require.NoError(t, <-done)
		<-backend.reading

		// A rollback goes back to the backup that is being read.
		rolledBack := make(chan error, 1)
		go func() { rolledBack <- manager.Rollback(t.Context()) }()
		time.Sleep(100 * time.Millisecond)
		assert.Empty(t, rolledBack, "the rollback did not wait")
		backend.rules <- "second"
		require.NoError(t, <-done)
		require.NoError(t, <-rolledBack)
		assert.Equal(t, "second", backend.restored)
	})

	t.Run("the first command starts last", func(t *testing.T) {
		backend := &slowBackend{reading: make(chan struct{}, 2), rules: make(chan string, 2)}
		manager := NewBackupManager(backend)
		lease := &agentlease.Lease{}
		lease.Protect()
		grant := lease.Install("", "", "1", agentlease.Now().Add(time.Hour))
		first, second := agentlease.WithGrant(t.Context(), grant), agentlease.WithGrant(t.Context(), grant)
		backend.rules <- "first"
		require.NoError(t, manager.CreateBackup(first))
		backend.rules <- "second"
		require.NoError(t, manager.CreateBackup(second))
		assert.False(t, manager.HasBackup())
		require.NoError(t, agentlease.Begin(second))
		require.NoError(t, agentlease.Begin(first))
		require.NoError(t, manager.Rollback(t.Context()))
		assert.Equal(t, "second", backend.restored)
	})
}
