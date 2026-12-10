package identity

import "net"

type defaultAdapter struct {
	index  int
	metric uint64
}

func primaryMAC() []byte {
	var selected defaultAdapter
	var mac net.HardwareAddr
	for _, candidate := range defaultAdapters() {
		if selected.index != 0 && (candidate.metric > selected.metric ||
			(candidate.metric == selected.metric && candidate.index >= selected.index)) {
			continue
		}
		iface, err := net.InterfaceByIndex(candidate.index)
		if err != nil || iface.Flags&net.FlagUp == 0 ||
			iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 ||
			!eligibleAdapter(iface) || !usableMAC(iface.HardwareAddr) {
			continue
		}
		selected, mac = candidate, iface.HardwareAddr
	}
	return mac
}
