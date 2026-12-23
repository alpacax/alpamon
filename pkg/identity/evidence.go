package identity

import (
	"encoding/json"
	"net"
	"slices"
)

// Evidence tells hosts apart that have neither a firmware nor a cloud ID. It is
// saved on the host and never sent. What could not be read is empty.
type Evidence struct {
	BootID string `json:"boot_id,omitempty"`
	// Global and Local are the hardware addresses of all network cards, by who
	// administers them. Two hosts can have the same local one.
	Global []string `json:"global,omitempty"`
	Local  []string `json:"local,omitempty"`
}

func collectEvidence() Evidence {
	var result Evidence
	if id := trimASCII(bootID()); observationUUID(id) != nil {
		result.BootID = id
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return result
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback == 0 {
			result.add(iface.HardwareAddr)
		}
	}
	return result
}

func (e *Evidence) add(address net.HardwareAddr) {
	// Every router of a virtual router group has the same 00:00:5e address.
	if !usableMAC(address) || (address[0] == 0 && address[1] == 0 && address[2] == 0x5e) {
		return
	}
	list := &e.Global
	if address[0]&2 != 0 {
		list = &e.Local
	}
	if text := address.String(); !slices.Contains(*list, text) {
		*list = append(*list, text)
	}
}

// sameHost reports whether both were read on one host. If not, it is unknown.
func (e Evidence) sameHost(other Evidence) bool {
	if share(e.Global, other.Global) {
		return true
	}
	return e.BootID != "" && e.BootID == other.BootID &&
		(share(e.Local, other.Local) || !e.hasAddress() || !other.hasAddress())
}

func (e Evidence) hasAddress() bool { return len(e.Global)+len(e.Local) > 0 }

func share(a, b []string) bool {
	return slices.ContainsFunc(a, func(address string) bool { return slices.Contains(b, address) })
}

func (e Evidence) encode() (string, error) {
	data, err := json.Marshal(e)
	return string(data), err
}

// decodeEvidence takes evidence that cannot be read as none.
func decodeEvidence(data string) Evidence {
	var result Evidence
	if json.Unmarshal([]byte(data), &result) != nil {
		return Evidence{}
	}
	return result
}
