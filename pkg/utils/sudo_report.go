package utils

// SudoReport describes the host's sudo installation and approval plugin configuration.
type SudoReport struct {
	Schema  int    `json:"schema"`
	Kind    string `json:"kind"`
	Version string `json:"version,omitempty"`
	Plugin  string `json:"plugin"`
	Reason  string `json:"reason,omitempty"`
}
