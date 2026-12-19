package utils

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWirePathRoundtripUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix-specific behavior")
	}

	cases := []string{"/home/foo", "/tmp/a/b", "/"}
	for _, p := range cases {
		assert.Equal(t, p, ToWirePath(p), "ToWirePath(%q) (no-op on Unix)", p)
		assert.Equal(t, p, FromWirePath(p), "FromWirePath(%q) (no-op on Unix)", p)
	}
}

func TestWirePathRoundtripWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-specific behavior")
	}

	cases := []struct {
		native string
		wire   string
	}{
		{`C:\Users\Administrator`, "/C:/Users/Administrator"},
		{`c:\foo\bar`, "/c:/foo/bar"},
		{`C:\`, "/C:/"},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.wire, ToWirePath(tc.native), "ToWirePath(%q)", tc.native)
		assert.Equal(t, tc.native, FromWirePath(tc.wire), "FromWirePath(%q)", tc.wire)
	}

	// FromWirePath should also accept already-native input
	assert.Equal(t, `C:\Users\foo`, FromWirePath(`C:\Users\foo`), "FromWirePath(native) should pass through")

	// Bare "/C:" (breadcrumb click on drive letter) normalizes to drive root
	assert.Equal(t, `C:\`, FromWirePath("/C:"), "FromWirePath(\"/C:\")")
}

func TestWindowsPathGrammar(t *testing.T) {
	for _, name := range []string{"..", ".. .", "file.", "file ", "name:stream", "NUL", "con.txt", "CoM1", "LPT².dat", "PROGRA~1", "short~13.txt", "a?", "a*", "a|", "a<", "a>", "a\"", "a\x7f", "a\u0081", ".", ""} {
		p := "/C:/dir/" + name + "/file"
		_, err := windowsTransferPath(p, false)
		assert.Error(t, err, "%q", p)
	}
}

func TestWindowsDeviceNames(t *testing.T) {
	for _, name := range []string{
		"NUL .txt", "cOm1   .log", "con .bak", "aUx  .ini", "prn .out", "LPT² .dat",
		"COM0", "lpt0.txt", "CONIN$", "conout$", "ConIn$  .txt", "CONOUT$.log",
	} {
		_, err := windowsTransferPath("/C:/dir/"+name+"/file", false)
		assert.Error(t, err, name)
		assert.False(t, validWindowsZipName(`.\dir\`+name+`\file`), name)
	}
	for _, name := range []string{"COM10", "LPT01", "console", "CONIN", "CONOUT$2", "NUL file.txt", "myNUL .txt"} {
		_, err := windowsTransferPath("/C:/dir/"+name, false)
		assert.NoError(t, err, name)
		assert.True(t, validWindowsZipName("./dir/"+name), name)
	}
}

func TestWindowsPathSuffix(t *testing.T) {
	for _, p := range []string{"/C:", "/C:/", "/", "relative", "~/dir", "/C:/data", "/C:/folder/file.txt"} {
		for _, read := range []bool{true, false} {
			got, err := windowsTransferPath(p, read)
			require.NoError(t, err)
			assert.Equal(t, p, got)
		}
	}
	got, err := windowsTransferPath("/C:/data/", true)
	require.NoError(t, err)
	assert.Equal(t, "/C:/data", got)
	_, err = windowsTransferPath("/C:/data/", false)
	assert.Error(t, err)
	for _, p := range []string{"/C:/data//", "/C://", "//", "/C:/a/../b", `/C:/a\..\b`, `C:\a\..\b`, `/C:/a\b`, "/C:relative", "C:relative"} {
		_, err := windowsTransferPath(p, true)
		assert.Error(t, err, p)
	}
}
