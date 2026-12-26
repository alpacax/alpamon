package common

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"time"
)

// OptionalUint64 distinguishes an explicit zero from an absent or null value.
type OptionalUint64 struct {
	Value   uint64
	Present bool
}

func (v *OptionalUint64) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*v = OptionalUint64{}
		return nil
	}
	var value uint64
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*v = OptionalUint64{Value: value, Present: true}
	return nil
}

// CommandArgs is a strongly-typed struct for all command arguments
type CommandArgs struct {
	// Common fields
	SessionID string
	// CommandID is the UUID of the deploy shell Command that originated
	// this execution (propagated from protocol.Command.ID). Empty for
	// non-Command-driven work such as internal collectors.
	CommandID   string
	URL         string
	Command     string
	Timeout     time.Duration
	AllowSh     bool
	SingleStart bool

	// User management
	Username   string
	Groupname  string
	Groupnames []string
	// ManagedGroupnames lists the supplementary groups Alpacon manages on
	// this host. Non-nil switches moduser to reconcile mode, which replaces
	// only these groups and keeps every other current one; nil (the key
	// absent, as from a server that predates it) keeps the whole-list replace.
	ManagedGroupnames       []string
	HomeDirectory           string
	HomeDirectoryPermission string
	Home                    *string
	ArchiveTo               string
	PurgeHomeDirectory      bool
	UID                     uint64
	LockUID                 OptionalUint64
	GID                     uint64
	Comment                 string
	Shell                   string
	Groups                  []uint64
	IsServiceAccount        bool

	// File operations
	Type           string
	Content        string
	Path           string
	Paths          []string
	Files          []File
	AllowOverwrite bool
	AllowUnzip     bool
	UseBlob        bool
	Multipart

	// Verified file execution (shell type "file", ADR 0053).
	// VerifiedFile is an open descriptor whose sha256 already matched the
	// approved digest. The child inherits that descriptor and ExecArgs names
	// it by its descriptor path, so the object that was verified is the object
	// that runs—nothing between the check and the exec resolves the path
	// again. The runner owns the descriptor and closes it after execution.
	VerifiedFile *os.File
	ExecArgs     []string

	// Terminal operations
	Rows  uint16
	Cols  uint16
	Input string

	// Tunnel operations
	TargetPort int
	ClientType string // cli, web, editor

	// Environment
	Env map[string]string

	// Upgrade operations.
	// PackageProxy is an optional proxy URL for closed-network deployments,
	// applied only to the package-manager upgrade shell and the GitHub
	// version lookup. Empty means no proxy (existing behavior).
	PackageProxy string
	// Upgrade is the server-pinned upgrade target. Nil when the payload has
	// no target version, which keeps the legacy "latest" upgrade path.
	Upgrade *UpgradeTarget

	// ChunkCallback, if non-nil, receives streamed stdout/stderr chunks with
	// the ctx live at emit time. Sequencing is the caller's responsibility.
	ChunkCallback func(ctx context.Context, content string)

	// Firewall operations
	Keys         []string
	ChainName    string
	Method       string
	Chain        string
	Protocol     string
	PortStart    int
	PortEnd      int
	DPorts       []int
	ICMPType     string
	Source       string
	Destination  string
	Target       string
	Description  string
	Priority     int
	RuleType     string
	Rules        []FirewallRule
	Operation    string
	RuleID       string
	OldRuleID    string
	AssignmentID string
	ServerID     string
	ChainNames   []string

	// Backend information
	Backend string // Backend type: iptables, nftables, firewalld, ufw
	Table   string // iptables/nftables table: filter, nat, mangle, raw, security
	Family  string // IP family: ip (IPv4), ip6 (IPv6), inet, arp, bridge, netdev

	// Firewalld specific
	Zone              string // Firewalld zone (default, public, etc.)
	Service           string // Firewalld service name
	FirewalldRuleType string // Firewalld rule type: service, port, rich

	// UFW specific
	Direction string // UFW direction: in, out
	Interface string // UFW interface name
}

// MayUseParts reports whether the server allowed parts for any file cmd moves.
func (a *CommandArgs) MayUseParts(cmd string) bool {
	switch cmd {
	case Upload.String():
		return a.InParts
	case Download.String():
		if len(a.Files) == 0 {
			return a.InParts
		}
		return slices.ContainsFunc(a.Files, func(f File) bool { return f.InParts })
	}
	return false
}

// UpgradeTarget pins an upgrade to one release. Only TargetVersion is
// required; the handler derives every other field it needs when absent.
type UpgradeTarget struct {
	TargetVersion     string
	ArtifactURL       string
	ArtifactDigest    string
	ChecksumsURL      string
	SignatureURL      string
	AttemptID         string
	HealthGracePeriod time.Duration
}

// File represents a file transfer operation
type File struct {
	Username       string `json:"username"`
	Groupname      string `json:"groupname"`
	Type           string `json:"type"`
	Content        string `json:"content"`
	Path           string `json:"path"`
	AllowOverwrite bool   `json:"allow_overwrite"`
	AllowUnzip     bool   `json:"allow_unzip"`
	URL            string `json:"url"`
	Multipart
}

// Multipart holds the fields the server adds when a file may travel to or from
// storage in parts. Without InParts the other fields mean nothing and the
// transfer is a single request.
type Multipart struct {
	InParts bool `json:"multipart,omitempty"`
	// MultipartThreshold is the size in bytes from which the agent sends a file
	// in parts. Zero selects the agent's default.
	MultipartThreshold int64 `json:"multipart_threshold,omitempty"`
	// The stored object, when the agent receives a file that was sent in parts.
	DeclaredSize int64  `json:"declared_size,omitempty"`
	PartSize     int64  `json:"part_size,omitempty"`
	PartsSHA256  string `json:"parts_sha256,omitempty"`
}

// FirewallRule represents a single firewall rule
type FirewallRule struct {
	ChainName   string `json:"chain_name"`
	Method      string `json:"method"`
	Chain       string `json:"chain"`
	Protocol    string `json:"protocol"`
	PortStart   int    `json:"port_start"`
	PortEnd     int    `json:"port_end"`
	DPorts      []int  `json:"dports"`
	ICMPType    string `json:"icmp_type"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Target      string `json:"target"`
	Description string `json:"description"`
	Priority    int    `json:"priority"`
	RuleType    string `json:"rule_type"`
	RuleID      string `json:"rule_id"`
	OldRuleID   string `json:"old_rule_id"`
	Operation   string `json:"operation"`
}
