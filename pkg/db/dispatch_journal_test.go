package db

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/db/ent/commandjournal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func openTestJournal(t *testing.T, path string) (*DispatchJournal, func()) {
	t.Helper()
	client := InitTestDB(path)
	closeOnce := sync.OnceFunc(func() { _ = client.Close() })
	t.Cleanup(closeOnce)
	return NewDispatchJournal(client), closeOnce
}

func TestDispatchJournalAcceptsACommandOnceAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alpamon.db")
	journal, stop := openTestJournal(t, path)

	accepted, err := journal.AcceptCommand("command", "one")
	require.NoError(t, err)
	assert.True(t, accepted)
	accepted, err = journal.AcceptCommand("command", "one")
	require.NoError(t, err)
	assert.False(t, accepted)
	require.NoError(t, journal.SaveReceipt("receipt", []byte(`{"result":"confirmed"}`)))
	require.NoError(t, journal.SaveReceipt("receipt", []byte(`{"result":"failed"}`)))
	stop() // no shutdown work is needed for the rows to stay

	journal, stop = openTestJournal(t, path)
	accepted, err = journal.AcceptCommand("command", "two")
	require.NoError(t, err)
	assert.False(t, accepted, "a restart must not make the command new, whatever connection it names")
	receipts, err := journal.Receipts()
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{"receipt": []byte(`{"result":"confirmed"}`)}, receipts, "the first result stays")

	stop()
	accepted, err = journal.AcceptCommand("after", "two")
	assert.Error(t, err)
	assert.False(t, accepted)
}

func TestDispatchJournalSaysWhenItHasNoTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alpamon.db")
	journal, stop := openTestJournal(t, path)
	known, err := journal.KnowsCommand("command")
	require.NoError(t, err)
	assert.False(t, known)
	stop()
	_, err = journal.KnowsCommand("command")
	require.Error(t, err)
	assert.NotErrorIs(t, err, fs.ErrNotExist, "a failure says nothing about the table")

	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = raw.Exec("DROP TABLE " + commandjournal.Table)
	require.NoError(t, err)
	require.NoError(t, raw.Close())
	client, err := Open(t.Context(), path) // the recorded migration does not run again
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	_, err = NewDispatchJournal(client).KnowsCommand("command")
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

func TestDispatchJournalTrimsOnlyWhatCannotComeBack(t *testing.T) {
	journal, _ := openTestJournal(t, filepath.Join(t.TempDir(), "alpamon.db"))
	ctx := t.Context()
	start := time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC)
	at := start
	journal.now = func() time.Time { return at }
	accept := func(command, connection string, want bool) {
		t.Helper()
		accepted, err := journal.AcceptCommand(command, connection)
		require.NoError(t, err)
		assert.Equal(t, want, accepted, command)
	}
	has := func(command string, want bool) {
		t.Helper()
		found, err := journal.client.CommandJournal.Query().Where(commandjournal.ID(command)).Exist(ctx)
		require.NoError(t, err)
		assert.Equal(t, want, found, command)
	}

	accept("old", "one", true)
	require.NoError(t, journal.SaveReceipt("old", []byte("{}")))
	at = start.AddDate(1, 0, 0)
	accept("new", "one", true)
	has("old", true) // its connection is still the current one, and can still deliver it
	accept("old", "one", false)

	accept("next", "two", true)
	has("old", false)
	has("new", true)

	receipts, err := journal.Receipts()
	require.NoError(t, err)
	assert.Empty(t, receipts, "an old receipt is not loaded")
	require.NoError(t, journal.SaveReceipt("new", []byte("{}")))
	count, err := journal.client.ControlReceipt.Query().Count(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, count)
}

func TestDispatchJournalSharesTheDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alpamon.db")
	journal, _ := openTestJournal(t, path)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// Duplicates race with each other and with the writers of the metrics.
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			ok, err := journal.AcceptCommand(fmt.Sprint("command-", i%10), "one")
			assert.NoError(t, err)
			if ok {
				accepted.Add(1)
			}
		})
		wg.Go(func() {
			_ = journal.client.CPU.Create().SetUsage(1).SetTimestamp(time.Now()).Exec(ctx)
		})
	}
	wg.Wait()
	assert.EqualValues(t, 10, accepted.Load())

	raw, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	conn, err := raw.Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.ExecContext(ctx, "BEGIN EXCLUSIVE")
	require.NoError(t, err)
	time.AfterFunc(200*time.Millisecond, func() { _, _ = conn.ExecContext(context.Background(), "COMMIT") })
	ok, err := journal.AcceptCommand("waits", "two")
	require.NoError(t, err)
	assert.True(t, ok)
}
