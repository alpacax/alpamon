package pkgsign_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/alpacax/alpamon/v2/internal/pkgsign/pkgsigntest"
)

// Old versions of rpm and yum parse keys with code of their own, and refuse
// some keys that gpgv accepts. Set to 1, each variable makes a missing tool
// fail the test instead of skipping it.
const (
	requireRPMEnv = "PKGSIGN_REQUIRE_RPM"
	requireYumEnv = "PKGSIGN_REQUIRE_YUM"
)

func TestArmoredKeys_ImportWithRPM(t *testing.T) {
	rpm := lookTool(t, "rpm", requireRPMEnv)
	db := t.TempDir()
	out, err := exec.Command(rpm, "--dbpath", db, "--import", writeBundle(t)).CombinedOutput()
	require.NoError(t, err, string(out))
	// rpm 4.11 exits with 0 even when it imports only some of the keys.
	list, err := exec.Command(rpm, "--dbpath", db, "-q", "gpg-pubkey", "--qf", "%{VERSION}\n").Output()
	require.NoError(t, err)
	assert.Len(t, strings.Fields(string(list)), 2, "%s", list)
}

// yum 3 runs this parser when it imports the gpgkey of a repository.
func TestArmoredKeys_ParseWithYum(t *testing.T) {
	python := lookTool(t, "python2", requireYumEnv)
	if err := exec.Command(python, "-c", "import yum.misc").Run(); err != nil {
		if os.Getenv(requireYumEnv) == "1" {
			require.NoError(t, err, "yum is required by %s", requireYumEnv)
		}
		t.Skip("yum 3 is not installed")
	}
	out, err := exec.Command(python, "-c",
		"import sys, yum.misc; print(len(yum.misc.getgpgkeyinfo(open(sys.argv[1]).read(), multiple=True)))",
		writeBundle(t)).CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Equal(t, "2\n", string(out))
}

func lookTool(t *testing.T, name, requireEnv string) string {
	t.Helper()
	bin, err := exec.LookPath(name)
	if err != nil {
		if os.Getenv(requireEnv) == "1" {
			require.NoError(t, err, "%s is required by %s", name, requireEnv)
		}
		t.Skip(name + " is not installed")
	}
	return bin
}

func writeBundle(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keys.asc")
	require.NoError(t, os.WriteFile(path, armoredKeys(t, pkgsigntest.Bundle(t)), 0o600))
	return path
}
