//go:build !windows

package file

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/leasetest"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/stretchr/testify/require"
)

// uploadCounter counts the uploads it takes.
type uploadCounter struct{ uploads int }

func (c *uploadCounter) MultipartRequest(_ context.Context, _ string, body io.Reader, _ string, _ int64) ([]byte, int, error) {
	c.uploads++
	_, err := io.Copy(io.Discard, body)
	return nil, http.StatusOK, err
}

func (*uploadCounter) Delete(string, any, time.Duration) ([]byte, int, error) { return nil, 200, nil }
func (*uploadCounter) Post(string, any, time.Duration) ([]byte, int, error)   { return nil, 200, nil }

func TestTheEndOfTheConnectionStopsOnlyUnstartedCommands(t *testing.T) {
	transfer := func(name string, command common.CommandType, args func(t *testing.T, dir string) common.CommandArgs) leasetest.Case {
		return leasetest.Case{Name: name, Command: command, Setup: func(t *testing.T, executor *leasetest.Executor) leasetest.Run {
			api := &uploadCounter{}
			h := NewFileHandler(executor, api)
			h.demote = func(string, string, utils.DemoteOptions) (*utils.DemoteResult, error) { return nil, nil }
			dir := t.TempDir()
			dir, err := filepath.EvalSymlinks(dir)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "source"), []byte("content"), 0o600))
			commandArgs := args(t, dir)
			return leasetest.Run{Handler: h, Args: &commandArgs, State: func() []string {
				state := leasetest.Files(t, dir)
				if commandArgs.Path != "" {
					state = append(state, leasetest.Files(t, commandArgs.Path)...)
				}
				return append(state, fmt.Sprintf("%d uploads", api.uploads))
			}}
		}}
	}
	leasetest.Check(t, NewFileHandler(nil, nil), nil, []leasetest.Case{
		transfer("a file", common.Upload, func(_ *testing.T, dir string) common.CommandArgs {
			return common.CommandArgs{Username: "root", Paths: []string{filepath.Join(dir, "source")}}
		}),
		transfer("two files", common.Upload, func(_ *testing.T, dir string) common.CommandArgs {
			return common.CommandArgs{Username: "root", Paths: []string{filepath.Join(dir, "source"), filepath.Join(dir, "source")}}
		}),
		transfer("a file", common.Download, func(_ *testing.T, dir string) common.CommandArgs {
			return common.CommandArgs{Username: "root", Path: filepath.Join(dir, "target"), Type: "text", Content: "content"}
		}),
		transfer("two files", common.Download, func(_ *testing.T, dir string) common.CommandArgs {
			return common.CommandArgs{Username: "root", Files: []common.File{
				{Path: filepath.Join(dir, "one"), Type: "text", Content: "1"}, {Path: filepath.Join(dir, "two"), Type: "text", Content: "2"},
			}}
		}),
		transfer("a staged script", common.Rm, func(t *testing.T, _ string) common.CommandArgs {
			script := fmt.Sprintf("%s%x.sh", stagePrefix, rand.Uint64())
			require.NoError(t, os.WriteFile(script, nil, 0o600))
			t.Cleanup(func() { _ = os.Remove(script) })
			return common.CommandArgs{Path: script}
		}),
	})
}
