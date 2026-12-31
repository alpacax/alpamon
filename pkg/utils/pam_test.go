package utils

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQueryPamVersionCountsOnlyAnInstalledPackage(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the package query runs on Linux only")
	}
	tests := []struct {
		name  string
		state string
		want  string
	}{
		{"installed", "installed", "1.4.2"},
		{"removed with its record kept", "config-files", ""},
		{"interrupted install", "half-installed", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			// Answers a format string the way dpkg-query does.
			script := "#!/bin/sh\ncase \"$2\" in\n" +
				"*Status-Status*) printf '" + tt.state + " 1.4.2' ;;\n" +
				"*) printf '1.4.2' ;;\nesac\n"
			require.NoError(t, os.WriteFile(filepath.Join(dir, "dpkg-query"), []byte(script), 0o755))
			t.Setenv("PATH", dir)
			assert.Equal(t, tt.want, queryPamVersion())
		})
	}
}

// TestParseSSHDUsePAM covers the sshd -T output shapes we rely on.
func TestParseSSHDUsePAM(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want string
	}{
		{"enabled", "port 22\nusepam yes\npermitrootlogin no\n", "yes"},
		{"disabled", "usepam no\n", "no"},
		{"mixed case", "UsePAM Yes\n", "yes"},
		{"absent", "port 22\npermitrootlogin no\n", ""},
		{"empty", "", ""},
		{"unexpected value clamped", "usepam maybe\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, parseSSHDUsePAM(tt.out), "parseSSHDUsePAM(%q)", tt.out)
		})
	}
}
