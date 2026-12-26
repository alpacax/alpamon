package runner

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/alpacax/alpamon/v2/pkg/utils"
)

func init() {
	// Every report builder test must leave the host's sudo alone.
	getSudoReport = func() *utils.SudoReport {
		return &utils.SudoReport{Schema: 1, Kind: "sudo-rs", Version: "0.2.13", Plugin: "inactive", Reason: "not_supported"}
	}
}

func TestSudoReportOnCommitAndSync(t *testing.T) {
	for name, body := range map[string]any{
		"sync":      serverDataWithCapabilities(0, nil),
		"essential": collectEssentialData(),
		"full":      collectData(),
	} {
		t.Run(name, func(t *testing.T) {
			require.NotNil(t, body)
			data, err := json.Marshal(body)
			require.NoError(t, err)
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(data, &fields))
			require.Contains(t, fields, "sudo")
			assert.JSONEq(t, `{"schema":1,"kind":"sudo-rs","version":"0.2.13","plugin":"inactive","reason":"not_supported"}`, string(fields["sudo"]))
		})
	}
	for _, body := range []any{ServerData{}, commitData{}} {
		data, err := json.Marshal(body)
		require.NoError(t, err)
		assert.NotContains(t, string(data), `"sudo":`)
	}
}
