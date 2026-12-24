package identity

import (
	"context"
	"net"
	"os/exec"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func platformIdentifiers(ctx context.Context) (string, string) {
	var machine, firmware string
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err == nil {
		machine, _, _ = key.GetStringValue("MachineGuid")
		_ = key.Close()
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return "", machine
	}
	powershell := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	output, err := exec.CommandContext(ctx, powershell, "-NoProfile", "-NonInteractive", "-Command",
		"(Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID").Output()
	if err == nil {
		firmware = string(output)
	}
	return firmware, machine
}

// bootID is empty: the firmware ID tells these hosts apart.
func bootID() string { return "" }

func eligibleAdapter(iface *net.Interface) bool {
	row := windows.MibIfRow2{InterfaceIndex: uint32(iface.Index)}
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row); err != nil {
		return false
	}
	const hardwareInterface = 1 // HardwareInterface is the first bit.
	return row.InterfaceAndOperStatusFlags&hardwareInterface != 0 &&
		(row.Type == windows.IF_TYPE_ETHERNET_CSMACD || row.Type == windows.IF_TYPE_IEEE80211)
}

func defaultAdapters() []defaultAdapter {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return nil
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var routes []defaultAdapter
	for _, row := range table.Rows() {
		if row.DestinationPrefix.PrefixLength != 0 || row.Loopback != 0 || row.InterfaceIndex == 0 {
			continue
		}
		iface := windows.MibIpInterfaceRow{
			Family: row.DestinationPrefix.Prefix.Family, InterfaceLuid: row.InterfaceLuid,
		}
		if err := windows.GetIpInterfaceEntry(&iface); err != nil {
			continue
		}
		routes = append(routes, defaultAdapter{index: int(row.InterfaceIndex), metric: uint64(row.Metric) + uint64(iface.Metric)})
	}
	return routes
}
