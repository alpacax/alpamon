package file

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestSizedWriteOnWindows(t *testing.T) {
	const original, replacement = "the original content", "new"
	broken := errors.New("digest mismatch")
	for _, tc := range []struct {
		name              string
		exists, overwrite bool
		src               io.Reader
		size              int64
		want              string
		err               error
	}{
		{name: "new file", src: strings.NewReader(replacement), size: 3, want: replacement},
		{name: "existing file", exists: true, overwrite: true, src: strings.NewReader(replacement), size: 3, want: replacement},
		{name: "overwrite not allowed", exists: true, src: strings.NewReader(replacement), size: 3, want: original, err: os.ErrExist},
		{name: "source fails", exists: true, overwrite: true, src: io.MultiReader(strings.NewReader("part"), iotest.ErrReader(broken)), size: 100, want: original, err: broken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "file")
			if tc.exists {
				require.NoError(t, os.WriteFile(path, []byte(original), 0600))
			}
			require.ErrorIs(t, writeSizedFileAs(t.Context(), path, tc.src, nil, tc.overwrite, tc.size), tc.err)
			content, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(content))
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			assert.Len(t, entries, 1, "a temporary file was left behind")
		})
	}

	path := filepath.Join(t.TempDir(), "file")
	require.ErrorContains(t, writeSizedFileAs(t.Context(), path, iotest.ErrReader(broken), nil, false, 1<<62), "not enough free space")
}

// during returns content that runs hook before it ends.
func during(content string, hook func()) io.Reader {
	return io.MultiReader(strings.NewReader(content), iotest.DataErrReader(hookReader(hook)))
}

type hookReader func()

func (h hookReader) Read([]byte) (int, error) { h(); return 0, io.EOF }

func contentOf(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(content)
}

func TestNewFileIsOutOfReachUntilItIsComplete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	reached := false
	require.NoError(t, writeSizedFileAs(t.Context(), path, during("new", func() {
		reached = true
		assert.Error(t, os.WriteFile(path, []byte("other"), 0600))
		_, err := os.ReadFile(path)
		assert.Error(t, err)
	}), nil, false, 3))
	assert.True(t, reached)
	assert.Equal(t, "new", contentOf(t, path))
	require.NoError(t, os.Remove(path))

	broken := errors.New("digest mismatch")
	require.ErrorIs(t, writeSizedFileAs(t.Context(), path, io.MultiReader(strings.NewReader("part"), iotest.ErrReader(broken)), nil, false, 100), broken)
	_, err := os.Lstat(path)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestNewFileGetsTheAccessListOfItsDirectory(t *testing.T) {
	dir := t.TempDir()
	list := func(name string) string {
		descriptor, err := windows.GetNamedSecurityInfo(filepath.Join(dir, name), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		require.NoError(t, err)
		return descriptor.String()
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "plain"), nil, 0644))
	require.NoError(t, writeSizedFileAs(t.Context(), filepath.Join(dir, "sized"), strings.NewReader("new"), nil, false, 3))
	assert.Equal(t, list("plain"), list("sized"))
}

func TestReplacedFileKeepsItsAccessListAndLinks(t *testing.T) {
	dir := t.TempDir()
	path, link := filepath.Join(dir, "file"), filepath.Join(dir, "link")
	require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
	require.NoError(t, os.Link(path, link))
	output, err := exec.Command("icacls", path, "/inheritance:d", "/grant", "*S-1-5-32-546:R").CombinedOutput()
	require.NoError(t, err, string(output))
	list := func() string {
		descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		require.NoError(t, err)
		return descriptor.String()
	}
	before := list()
	longer := strings.Repeat("longer ", 100_000)
	require.NoError(t, writeSizedFileAs(t.Context(), path, strings.NewReader(longer), nil, true, int64(len(longer))))
	assert.Equal(t, before, list())
	assert.Equal(t, longer, contentOf(t, link))
}

// Someone who can swap a directory on the way to the file must not be able to
// send the agent's writes or removals elsewhere.
func TestSwappedDirectoryDoesNotRedirectTheTransfer(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  func(swap func()) io.Reader
		size int64
		want bool
	}{
		{"complete", func(swap func()) io.Reader { return during("new", swap) }, 3, true},
		{"failed", func(swap func()) io.Reader {
			return io.MultiReader(during("part", swap), iotest.ErrReader(errors.New("digest mismatch")))
		}, 100, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			junction, first, second := filepath.Join(dir, "junction"), filepath.Join(dir, "first"), filepath.Join(dir, "second")
			require.NoError(t, os.Mkdir(first, 0755))
			require.NoError(t, os.Mkdir(second, 0755))
			link := func(target string) {
				output, err := exec.Command("cmd", "/c", "mklink", "/J", junction, target).CombinedOutput()
				require.NoError(t, err, string(output))
			}
			link(first)
			err := writeSizedFileAs(t.Context(), filepath.Join(junction, "file"), tc.src(func() {
				require.NoError(t, os.Remove(junction))
				link(second)
				require.NoError(t, os.WriteFile(filepath.Join(second, "file"), []byte("someone else's"), 0600))
			}), nil, false, tc.size)
			assert.Equal(t, tc.want, err == nil, err)
			assert.Equal(t, "someone else's", contentOf(t, filepath.Join(second, "file")))
			if tc.want {
				assert.Equal(t, "new", contentOf(t, filepath.Join(first, "file")))
			} else {
				_, err := os.Lstat(filepath.Join(first, "file"))
				require.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
}

// Where the agent may not create a file beside the target it writes into the
// target itself, and only into the one it opened.
func TestWriteInPlaceStaysWithTheOpenFile(t *testing.T) {
	broken := errors.New("digest mismatch")
	for name, tail := range map[string]io.Reader{"complete": strings.NewReader(""), "failed": iotest.ErrReader(broken)} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			junction, first, second := filepath.Join(dir, "junction"), filepath.Join(dir, "first"), filepath.Join(dir, "second")
			for path, content := range map[string]string{first: "original", second: "someone else's"} {
				require.NoError(t, os.Mkdir(path, 0755))
				require.NoError(t, os.WriteFile(filepath.Join(path, "file"), []byte(content), 0600))
			}
			run := func(args ...string) {
				output, err := exec.Command(args[0], args[1:]...).CombinedOutput()
				require.NoError(t, err, string(output))
			}
			run("icacls", first, "/deny", "*S-1-1-0:(WD)")
			require.Error(t, os.WriteFile(filepath.Join(first, "other"), nil, 0600), "the directory still takes new files")
			run("cmd", "/c", "mklink", "/J", junction, first)

			src := io.MultiReader(during("new", func() {
				require.NoError(t, os.Remove(junction))
				run("cmd", "/c", "mklink", "/J", junction, second)
			}), tail)
			err := writeSizedFileAs(t.Context(), filepath.Join(junction, "file"), src, nil, true, 3)
			if name == "failed" {
				require.ErrorIs(t, err, broken)
				require.ErrorContains(t, err, transferio.DamageWarning)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, "new", contentOf(t, filepath.Join(first, "file")))
			assert.Equal(t, "someone else's", contentOf(t, filepath.Join(second, "file")))
		})
	}
}

func TestMappedFileIsNotDamaged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	original := strings.Repeat("original", 1<<14)
	require.NoError(t, os.WriteFile(path, []byte(original), 0600))
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	mapping, err := windows.CreateFileMapping(windows.Handle(file.Fd()), nil, windows.PAGE_READONLY, 0, 0, nil)
	require.NoError(t, err)
	defer func() { _ = windows.CloseHandle(mapping) }()
	view, err := windows.MapViewOfFile(mapping, windows.FILE_MAP_READ, 0, 0, 0)
	require.NoError(t, err)
	defer func() { _ = windows.UnmapViewOfFile(view) }()

	err = writeSizedFileAs(t.Context(), path, strings.NewReader("new"), nil, true, 3)
	require.ErrorIs(t, err, windows.ERROR_USER_MAPPED_FILE)
	assert.NotContains(t, err.Error(), transferio.DamageWarning)
	assert.Equal(t, original, contentOf(t, path))
}

func TestReplacementStopsWhenTheTargetIsAnotherFile(t *testing.T) {
	dir := t.TempDir()
	path, moved := filepath.Join(dir, "file"), filepath.Join(dir, "moved")
	require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
	err := writeSizedFileAs(t.Context(), path, during("new", func() {
		require.NoError(t, os.Rename(path, moved))
		require.NoError(t, os.WriteFile(path, []byte("someone else's"), 0600))
	}), nil, true, 3)
	require.ErrorContains(t, err, "became another file")
	assert.Equal(t, "someone else's", contentOf(t, path))
	assert.Equal(t, "original", contentOf(t, moved))
}

// A write of unknown size is what every transfer outside of parts is.
func TestUnsizedWriteStaysAnOrdinaryOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, []byte("the original content"), 0600))
	require.NoError(t, writeSizedFileAs(t.Context(), path, during("new", func() {
		entries, err := os.ReadDir(filepath.Dir(path))
		require.NoError(t, err)
		assert.Len(t, entries, 1, "a second copy was made")
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Less(t, info.Size(), int64(len("the original content")), "the file was not opened for writing in place")
	}), nil, true, 0))
	assert.Equal(t, "new", contentOf(t, path))
}

func TestSizedWriteTakesLongPaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), strings.Repeat("d", 200), strings.Repeat("f", 200))
	for _, content := range []string{"first", "second one"} {
		require.NoError(t, writeSizedFileAs(t.Context(), path, strings.NewReader(content), nil, true, int64(len(content))))
		assert.Equal(t, content, contentOf(t, path))
	}
}

func TestKilledAgentLeavesNoUnfinishedFile(t *testing.T) {
	const variable = "ALPAMON_TEST_UNFINISHED_FILE"
	if path := os.Getenv(variable); path != "" {
		_ = writeSizedFileAs(t.Context(), path, during("part", func() {
			fmt.Println("receiving")
			time.Sleep(time.Minute)
		}), nil, true, 100)
		return
	}
	for _, exists := range []bool{false, true} {
		dir := t.TempDir()
		path := filepath.Join(dir, "file")
		if exists {
			require.NoError(t, os.WriteFile(path, []byte("original"), 0600))
		}
		child := exec.Command(os.Args[0], "-test.run=^TestKilledAgentLeavesNoUnfinishedFile$")
		child.Env = append(os.Environ(), variable+"="+path)
		output, err := child.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, child.Start())
		line, err := bufio.NewReader(output).ReadString('\n')
		require.NoError(t, err)
		require.Contains(t, line, "receiving")
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.NotEmpty(t, entries)
		require.NoError(t, child.Process.Kill())
		_ = child.Wait()

		entries, err = os.ReadDir(dir)
		require.NoError(t, err)
		if exists {
			require.Len(t, entries, 1)
			assert.Equal(t, "original", contentOf(t, path))
		} else {
			assert.Empty(t, entries)
		}
	}
}
