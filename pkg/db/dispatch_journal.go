package db

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/accessoutbox"
	"github.com/alpacax/alpamon/v2/pkg/db/ent"
	"github.com/alpacax/alpamon/v2/pkg/db/ent/commandjournal"
	"github.com/alpacax/alpamon/v2/pkg/db/ent/controlreceipt"
	"github.com/rs/zerolog/log"
)

const (
	// journalRetention outlasts the seven days for which Alpacon resends an End.
	journalRetention = 8 * 24 * time.Hour
	// journalBusyRetry spaces the attempts while another writer holds the database.
	journalBusyRetry = 20 * time.Millisecond
)

// DispatchJournal implements runner.DispatchJournal on the agent's database.
type DispatchJournal struct {
	client *ent.Client
	now    func() time.Time

	mu sync.Mutex
	// trimmed is the connection since whose first command nothing was trimmed.
	trimmed string
}

// NewDispatchJournal returns the journal on client.
func NewDispatchJournal(client *ent.Client) *DispatchJournal {
	return &DispatchJournal{client: client, now: time.Now}
}

// KnowsCommand reports whether a command was accepted before. A writer that has not
// begun to commit does not hold it up. The error is an fs.ErrNotExist if the
// migration that adds the table has not succeeded yet.
func (j *DispatchJournal) KnowsCommand(commandID string) (known bool, err error) {
	err = whileBusy(func() (err error) {
		known, err = j.client.CommandJournal.Query().Where(commandjournal.ID(commandID)).Exist(context.Background())
		return err
	})
	if err != nil && strings.Contains(err.Error(), "no such table: "+commandjournal.Table) {
		err = fmt.Errorf("%w: %w", fs.ErrNotExist, err)
	}
	return known, err
}

// AcceptCommand records that a command was accepted from a connection. It
// reports false when the command was accepted before.
func (j *DispatchJournal) AcceptCommand(commandID, connectionID string) (bool, error) {
	ctx := context.Background()
	j.trimCommands(ctx, connectionID)
	err := whileBusy(func() error {
		return j.client.CommandJournal.Create().
			SetID(commandID).SetConnectionID(connectionID).SetAcceptedAt(j.now().UTC()).Exec(ctx)
	})
	if ent.IsConstraintError(err) {
		return false, nil
	}
	return err == nil, err
}

// trimCommands forgets old commands once for each connection. Only the connection
// that a command was meant for can deliver it, and a connection ID is never used
// again. So a command of any other connection is refused with or without its row,
// even when the clock is wrong. Rows of the current connection always stay.
func (j *DispatchJournal) trimCommands(ctx context.Context, current string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.trimmed == current {
		return
	}
	err := whileBusy(func() error {
		_, err := j.client.CommandJournal.Delete().Where(
			commandjournal.ConnectionIDNEQ(current),
			commandjournal.AcceptedAtLT(j.now().UTC().Add(-journalRetention)),
		).Exec(ctx)
		return err
	})
	if err != nil {
		log.Warn().Err(err).Msg("Could not trim the command journal.")
		return
	}
	j.trimmed = current
}

// Receipts returns the results that still answer a repeated control.
func (j *DispatchJournal) Receipts() (map[string][]byte, error) {
	var rows []*ent.ControlReceipt
	err := whileBusy(func() (err error) {
		rows, err = j.client.ControlReceipt.Query().
			Where(controlreceipt.RecordedAtGTE(j.now().UTC().Add(-journalRetention))).All(context.Background())
		return err
	})
	receipts := make(map[string][]byte, len(rows))
	for _, row := range rows {
		receipts[row.ID] = row.Result
	}
	return receipts, err
}

// SaveReceipt keeps the result of a control, unless it has one already.
func (j *DispatchJournal) SaveReceipt(id string, result []byte) error {
	ctx := context.Background()
	err := whileBusy(func() error {
		return j.client.ControlReceipt.Create().
			SetID(id).SetResult(result).SetRecordedAt(j.now().UTC()).Exec(ctx)
	})
	if err != nil && !ent.IsConstraintError(err) {
		return err
	}
	return whileBusy(func() error {
		_, err := j.client.ControlReceipt.Delete().
			Where(controlreceipt.RecordedAtLT(j.now().UTC().Add(-journalRetention))).Exec(ctx)
		return err
	})
}

// whileBusy repeats work while another writer holds the database. It has no limit,
// because a context does not end a wait for the shared cache: the caller sets one.
func whileBusy(work func() error) error {
	for {
		err := work()
		if !accessoutbox.IsBusy(err) {
			return err
		}
		time.Sleep(journalBusyRetry)
	}
}
