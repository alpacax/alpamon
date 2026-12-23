package identity

import (
	"context"
	"net"
	"os/exec"
	"regexp"
	"strings"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

var iokitPlatformUUID = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([0-9A-Fa-f-]+)"`)

func platformIdentifiers(ctx context.Context) (string, string) {
	output, err := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return "", ""
	}
	parts := iokitPlatformUUID.FindSubmatch(output)
	if len(parts) != 2 {
		return "", ""
	}
	return string(parts[1]), ""
}

// bootID is empty: the firmware ID tells these hosts apart.
func bootID() string { return "" }

func eligibleAdapter(iface *net.Interface) bool {
	// Darwin's en interfaces represent Ethernet and Wi-Fi, including the
	// virtual NICs that a hypervisor exposes as hardware to the guest.
	index := strings.TrimPrefix(iface.Name, "en")
	return index != iface.Name && index != "" && strings.Trim(index, "0123456789") == ""
}

func defaultAdapters() []defaultAdapter {
	rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil
	}
	var routes []defaultAdapter
	for _, message := range messages {
		entry, ok := message.(*route.RouteMessage)
		if !ok || entry.Index <= 0 || len(entry.Addrs) <= unix.RTAX_NETMASK ||
			entry.Flags&unix.RTF_UP == 0 ||
			entry.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE|unix.RTF_HOST|unix.RTF_IFSCOPE) != 0 ||
			!unspecifiedAddress(entry.Addrs[unix.RTAX_DST]) {
			continue
		}
		mask := entry.Addrs[unix.RTAX_NETMASK]
		if mask == nil || unspecifiedAddress(mask) {
			// Darwin's unscoped default routes do not expose a cost metric.
			routes = append(routes, defaultAdapter{index: entry.Index})
		}
	}
	return routes
}

func unspecifiedAddress(addr route.Addr) bool {
	switch value := addr.(type) {
	case *route.Inet4Addr:
		return value.IP == [4]byte{}
	case *route.Inet6Addr:
		return value.IP == [16]byte{}
	default:
		return false
	}
}
