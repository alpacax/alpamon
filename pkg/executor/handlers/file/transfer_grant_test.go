package file

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestATransferStaysWithTheConnectionOfItsCommand(t *testing.T) {
	const ended = "the connection that delivered the command"
	previousLease, previousSettings := agentlease.Agent, config.GlobalSettings
	t.Cleanup(func() { agentlease.Agent, config.GlobalSettings = previousLease, previousSettings })

	var hits atomic.Int32
	var leases []string
	var during func() // runs while the server answers
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		leases = append(leases, r.Header.Get(agentlease.LeaseHeader))
		if during != nil {
			during()
		}
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "content")
	}))
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	require.NoError(t, err)
	storage := "http://" + net.JoinHostPort("localhost", port) + "/object"

	setup := func(t *testing.T) (h *FileHandler, ctx context.Context, reconnect func(), dir string) {
		config.GlobalSettings = config.Settings{ServerURL: server.URL, ID: "agent-id", Key: "agent-key"}
		agentlease.Agent = &agentlease.Lease{}
		agentlease.Agent.Protect()
		install := func(lease string) *agentlease.Grant {
			return agentlease.Agent.Install("", lease, "1", agentlease.Now().Add(time.Minute))
		}
		hits.Store(0)
		leases, during = nil, nil
		h = NewFileHandler(common.NewMockCommandExecutor(t), scheduler.InitSession())
		h.demote = func(string, string, utils.DemoteOptions) (*utils.DemoteResult, error) { return nil, nil }
		dir, err := filepath.EvalSymlinks(t.TempDir()) // without the short names of Windows, which transfers refuse
		require.NoError(t, err)
		return h, agentlease.WithGrant(t.Context(), install("first")), func() { install("second") }, dir
	}
	download := func(dir, name, kind, content string) common.File {
		return common.File{Path: utils.ToWirePath(filepath.Join(dir, name)), Type: kind, Content: content}
	}

	for name, source := range map[string][2]string{
		"the server": {"url", "/file"}, "storage": {"url", storage}, "the command": {"text", "content"},
	} {
		t.Run("download from "+name, func(t *testing.T) {
			h, ctx, reconnect, dir := setup(t)
			file := download(dir, "live", source[0], source[1])
			code, message, err := h.Execute(ctx, "download", &common.CommandArgs{Path: file.Path, Type: file.Type, Content: file.Content})
			require.NoError(t, err)
			require.Zero(t, code, message)
			assert.FileExists(t, filepath.Join(dir, "live"))

			ctx = agentlease.WithGrant(t.Context(), agentlease.FromContext(ctx)) // the next command of the connection
			reconnect()
			hits.Store(0)
			file = download(dir, "late", source[0], source[1])
			code, message, err = h.Execute(ctx, "download", &common.CommandArgs{Path: file.Path, Type: file.Type, Content: file.Content})
			require.NoError(t, err)
			assert.Equal(t, 1, code)
			assert.Contains(t, message, ended)
			assert.Zero(t, hits.Load())
			assert.NoFileExists(t, filepath.Join(dir, "late"))
		})
	}
	t.Run("download whose connection ends during the request", func(t *testing.T) {
		h, ctx, reconnect, dir := setup(t)
		during = reconnect
		file := download(dir, "late", "url", storage)
		code, message, err := h.Execute(ctx, "download", &common.CommandArgs{Path: file.Path, Type: file.Type, Content: file.Content})
		require.NoError(t, err)
		assert.Equal(t, 1, code)
		assert.Contains(t, message, ended)
		assert.NoFileExists(t, filepath.Join(dir, "late"))
	})
	t.Run("the rest of a started download", func(t *testing.T) {
		h, ctx, reconnect, dir := setup(t)
		during = reconnect
		code, message, err := h.Execute(ctx, "download", &common.CommandArgs{Files: []common.File{
			download(dir, "one", "text", "content"),
			download(dir, "two", "url", storage),
			download(dir, "three", "url", "/file"),
		}})
		require.NoError(t, err)
		assert.FileExists(t, filepath.Join(dir, "two"), "a started command goes on")
		assert.Equal(t, 1, code, "but not with the lease of another connection")
		assert.Contains(t, message, ended)
		assert.EqualValues(t, 1, hits.Load())
		assert.NoFileExists(t, filepath.Join(dir, "three"))
	})
	t.Run("a failed file before the last one", func(t *testing.T) {
		h, ctx, reconnect, dir := setup(t)
		during = reconnect
		files := []common.File{
			download(dir, "one", "text", "content"),
			download(dir, "two", "url", storage),
			download(dir, "three", "url", "/file"),
			download(dir, "four", "text", "content"),
			download(dir, "one", "text", "again"),
			download(dir, "five", "text", "content"),
		}
		code, message, err := h.Execute(ctx, "download", &common.CommandArgs{Files: files})
		require.NoError(t, err)
		assert.Equal(t, 1, code)
		assert.Contains(t, message, "2 of 6 files failed: ")
		assert.Contains(t, message, files[2].Path+": ")
		assert.Contains(t, message, files[4].Path+": ")
		assert.Contains(t, message, "already exists")
		assert.NotContains(t, message, files[3].Path)
		assert.FileExists(t, filepath.Join(dir, "five"), "the others go on")

		// Without an installation key the last file decides, as before.
		dir = t.TempDir()
		dir, err = filepath.EvalSymlinks(dir)
		require.NoError(t, err)
		code, message, err = h.Execute(t.Context(), "download", &common.CommandArgs{Files: []common.File{
			download(dir, "one", "text", "content"), download(dir, "one", "text", "again"), download(dir, "two", "text", "content"),
		}})
		require.NoError(t, err)
		assert.Zero(t, code)
		assert.Equal(t, "Successfully downloaded files.", message)
	})
	t.Run("a refused file does not start the command", func(t *testing.T) {
		h, ctx, reconnect, dir := setup(t)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "old"), nil, 0o600))
		during = reconnect
		code, message, err := h.Execute(ctx, "download", &common.CommandArgs{Files: []common.File{
			download(dir, "old", "text", "content"), download(dir, "late", "url", storage),
		}})
		require.NoError(t, err)
		assert.Equal(t, 1, code)
		assert.Contains(t, message, agentlease.ErrEnded.Error())
		assert.NoFileExists(t, filepath.Join(dir, "late"))
	})
	for name, blob := range map[string]bool{"the server": false, "storage": true} {
		t.Run("upload to "+name, func(t *testing.T) {
			h, ctx, reconnect, dir := setup(t)
			source := filepath.Join(dir, "source")
			require.NoError(t, os.WriteFile(source, []byte("content"), 0o600))
			args := &common.CommandArgs{Content: "/file", Paths: []string{utils.ToWirePath(source)}, UseBlob: blob}
			if blob {
				args.Content = storage
			}
			code, message, err := h.Execute(ctx, "upload", args)
			require.NoError(t, err)
			require.Zero(t, code, message)
			if !blob {
				assert.Equal(t, []string{"first"}, leases)
			}

			ctx = agentlease.WithGrant(t.Context(), agentlease.FromContext(ctx))
			reconnect()
			hits.Store(0)
			args.Paths = []string{utils.ToWirePath(filepath.Join(dir, "missing"))} // nothing looks for it
			code, message, err = h.Execute(ctx, "upload", args)
			require.NoError(t, err)
			assert.Equal(t, 1, code)
			assert.Contains(t, message, ended)
			assert.Zero(t, hits.Load())
		})
	}
}
