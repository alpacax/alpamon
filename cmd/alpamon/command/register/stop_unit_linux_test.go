package register

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStopSystemdUnitOnLegacySystemctl(t *testing.T) {
	for _, tc := range []struct {
		state   string
		wantErr bool
	}{{"not-found", false}, {"loaded", true}} {
		t.Run(tc.state, func(t *testing.T) {
			dir := t.TempDir()
			script := `#!/bin/sh
case "$*" in
 "stop alpamon-restart.timer") exit 1 ;;
 "show -p LoadState alpamon-restart.timer") echo "LoadState=$TEST_UNIT_STATE" ;;
 *) exit 2 ;;
esac
`
			require.NoError(t, os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0700))
			t.Setenv("PATH", dir)
			t.Setenv("TEST_UNIT_STATE", tc.state)
			err := stopSystemdUnit("alpamon-restart.timer")
			if tc.wantErr {
				require.ErrorContains(t, err, "alpamon-restart.timer")
			} else {
				require.NoError(t, err)
			}
		})
	}
}
