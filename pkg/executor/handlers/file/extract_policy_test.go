package file

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/testutil"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransferExtractPolicy(t *testing.T) {
	var body bytes.Buffer
	zw := zip.NewWriter(&body)
	w, err := zw.Create("member")
	require.NoError(t, err)
	_, err = w.Write([]byte("replacement"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	payload := base64.StdEncoding.EncodeToString(body.Bytes())

	for _, tc := range []struct {
		name            string
		bulk, overwrite bool
	}{
		{"single keep", false, false}, {"single replace", false, true},
		{"bulk keep", true, false}, {"bulk replace", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := testutil.CanonicalTempDir(t)
			target := filepath.Join(dir, "member")
			require.NoError(t, os.WriteFile(target, []byte("original"), 0600))
			path := utils.ToWirePath(filepath.Join(dir, "payload.zip"))
			h := NewFileHandler(nil, nil)
			h.demote = func(string, string, utils.DemoteOptions) (*utils.DemoteResult, error) { return nil, nil }
			args := &common.CommandArgs{Path: path, Type: "base64", Content: payload, AllowUnzip: true, AllowOverwrite: tc.overwrite}
			if tc.bulk {
				args = &common.CommandArgs{AllowOverwrite: !tc.overwrite, Files: []common.File{{Path: path, Type: "base64", Content: payload, AllowUnzip: true, AllowOverwrite: tc.overwrite}}}
			}
			code, msg, err := h.Execute(t.Context(), common.Download.String(), args)
			require.NoError(t, err)
			got, err := os.ReadFile(target)
			require.NoError(t, err)
			if tc.overwrite {
				assert.Zero(t, code, msg)
				assert.Equal(t, "replacement", string(got))
			} else {
				assert.Equal(t, 1, code, msg)
				assert.Equal(t, "original", string(got))
			}
		})
	}
}
