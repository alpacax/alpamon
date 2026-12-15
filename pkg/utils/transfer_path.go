package utils

import (
	"errors"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode/utf8"
)

var (
	errWindowsPath = errors.New("invalid argument: invalid Windows transfer path")
	windowsAlias   = regexp.MustCompile(`(?i)^(?:CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³]|CONIN\$|CONOUT\$)[ ]*(?:\.|$)|~[0-9]+(?:\.|$)`)
)

// TransferPath checks the original spelling before a join or home expansion
// can discard components. Only host reads accept a directory suffix.
func TransferPath(p string, hostRead bool) (string, error) {
	if runtime.GOOS != "windows" {
		return FromWirePath(p), nil
	}
	wire, err := windowsTransferPath(p, hostRead)
	if err != nil {
		return "", err
	}
	native := FromWirePath(wire)
	if filepath.Clean(native) != native {
		return "", errWindowsPath
	}
	return native, nil
}

func windowsTransferPath(p string, hostRead bool) (string, error) {
	if p == "" || strings.HasPrefix(p, "//") {
		return "", errWindowsPath
	}
	if p == "/" {
		return p, nil
	}
	// Local account records and callers can already carry a native drive path.
	if len(p) >= 3 && isWireDriveLetter(p[0], p[1]) && p[2] == '\\' && !strings.Contains(p, "/") {
		hostRead = false
		p = "/" + strings.ReplaceAll(p, `\`, "/")
	}
	components := strings.TrimPrefix(p, "/")
	if len(p) >= 3 && p[0] == '/' && isWireDriveLetter(p[1], p[2]) {
		if len(p) == 3 || p[3:] == "/" {
			return p, nil
		}
		if p[3] != '/' {
			return "", errWindowsPath
		}
		components = p[4:]
	}
	if hostRead && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
		components = strings.TrimSuffix(components, "/")
	}
	if !validWindowsComponents(components, false) {
		return "", errWindowsPath
	}
	return p, nil
}

func validWindowsComponents(name string, allowDot bool) bool {
	if !utf8.ValidString(name) || hasControlBytes(name) || strings.ContainsAny(name, `\:<>|"?*`) {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if allowDot && part == "." {
			continue
		}
		if part == "" || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") || windowsAlias.MatchString(part) {
			return false
		}
	}
	return true
}
