package identity

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func platformIdentifiers(context.Context) (string, string) {
	firmware, _ := os.ReadFile("/sys/class/dmi/id/product_uuid")
	machine, _ := os.ReadFile("/etc/machine-id")
	return string(firmware), string(machine)
}

func bootID() string {
	id, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return string(id)
}

func eligibleAdapter(iface *net.Interface) bool {
	// Hardware and hypervisor-provided adapters have a backing kernel device.
	_, err := os.Stat(filepath.Join("/sys/class/net", iface.Name, "device"))
	return err == nil
}

func defaultAdapters() []defaultAdapter {
	rib, err := syscall.NetlinkRIB(unix.RTM_GETROUTE, unix.AF_UNSPEC)
	if err != nil {
		return nil
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil
	}
	var routes []defaultAdapter
	for _, message := range messages {
		if adapter, ok := linuxDefaultAdapter(message); ok {
			routes = append(routes, adapter)
		}
	}
	return routes
}

func linuxDefaultAdapter(message syscall.NetlinkMessage) (defaultAdapter, bool) {
	data := message.Data
	if message.Header.Type != unix.RTM_NEWROUTE || len(data) < unix.SizeofRtMsg ||
		(data[0] != unix.AF_INET && data[0] != unix.AF_INET6) || data[1] != 0 || data[2] != 0 ||
		data[7] != unix.RTN_UNICAST {
		return defaultAdapter{}, false
	}
	table := uint32(data[4])
	attrs, err := syscall.ParseNetlinkRouteAttr(&message)
	if err != nil {
		return defaultAdapter{}, false
	}
	var adapter defaultAdapter
	for _, attr := range attrs {
		if len(attr.Value) != 4 {
			continue
		}
		value := binary.NativeEndian.Uint32(attr.Value)
		switch attr.Attr.Type {
		case unix.RTA_TABLE:
			table = value
		case unix.RTA_OIF:
			adapter.index = int(value)
		case unix.RTA_PRIORITY:
			adapter.metric = uint64(value)
		}
	}
	return adapter, table == unix.RT_TABLE_MAIN && adapter.index > 0
}
