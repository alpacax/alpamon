package identity

import (
	"encoding/json"
	"fmt"
	"net"
	"slices"

	"github.com/alpacax/alpamon/v2/internal/filemark"
	"github.com/alpacax/alpamon/v2/pkg/db/ent"
)

// Evidence tells installations apart that have the same identifiers. It is saved on the
// host and never sent. What could not be read is empty. Only the files tell containers
// apart that share a kernel and a network. A clone of a whole file system, such as a ZFS
// or LVM snapshot, keeps the files as they are, so there the rest has to differ.
type Evidence struct {
	BootID string `json:"boot_id,omitempty"`
	// Global and Local are the hardware addresses of all network cards, by who
	// administers them. Two hosts can have the same local one.
	Global []string `json:"global,omitempty"`
	Local  []string `json:"local,omitempty"`
	// File is the fileMark of the key that this was saved with. Only a Store sets it.
	File string `json:"file,omitempty"`
	// copied means that the key is in another file now, or that this is not known.
	copied bool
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

// saveEvidence encodes the evidence of the host that made a key. Without the mark of the
// key this host would not be recognized later, so that is an error.
func (s *Store) saveEvidence(record string, evidence Evidence) (string, error) {
	mark, err := fileMark(s.files, record+".material")
	if err != nil {
		return "", fmt.Errorf("cannot read the details of a key file in %s: %w. Check the disk and the access to this directory, then try again", s.files.Name(), err)
	}
	evidence.File = mark
	data, err := json.Marshal(evidence)
	return string(data), err
}

// savedEvidence returns what saveEvidence saved. What cannot be read counts as none.
func (s *Store) savedEvidence(row *ent.IdentityRecord) Evidence {
	var result Evidence
	if json.Unmarshal([]byte(row.HostEvidence), &result) != nil {
		result = Evidence{}
	}
	mark, err := fileMark(s.files, row.ID+".material")
	result.copied = err != nil || !filemark.Same(result.File, mark)
	result.File = ""
	return result
}

// sameHost reports whether both were read on one host. If not, it is unknown.
func (e Evidence) sameHost(other Evidence) bool {
	shared := share(e.Global, other.Global)
	if e.BootID != "" && e.BootID == other.BootID {
		return shared || share(e.Local, other.Local) || !e.hasAddress() || !other.hasAddress()
	}
	// Some software and modems have the same global address on every host. When each
	// side also has one that the other lacks, the common one can be such an address.
	return shared && (contains(e.Global, other.Global) || contains(other.Global, e.Global))
}

// contains reports whether all contains each of some.
func contains(all, some []string) bool {
	return !slices.ContainsFunc(some, func(address string) bool { return !slices.Contains(all, address) })
}

func (e Evidence) hasAddress() bool { return len(e.Global)+len(e.Local) > 0 }

func share(a, b []string) bool {
	return slices.ContainsFunc(a, func(address string) bool { return slices.Contains(b, address) })
}
