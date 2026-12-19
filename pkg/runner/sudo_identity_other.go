//go:build !linux

package runner

import "net"

func sudoPeerHandle(net.Conn, int) (sudoPeerBinding, func()) {
	return sudoPeerBinding{state: func() sudoPeerState { return sudoPeerLive }}, func() {}
}

func sudoProcessUID(int) string { return "" }

func sudoClientDisconnected(*net.UnixConn) bool { return false }

func sudoUnifiedHierarchy() bool { return false }

func onlyAlpaconSudoGrant(int, string) (bool, string) { return false, "unsupported platform" }
