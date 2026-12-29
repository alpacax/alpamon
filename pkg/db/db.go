package db

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/db/ent"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/glebarez/go-sqlite"
)

const dbFileName = "alpamon.db"

var registerDriverOnce sync.Once

// registerDriver registers the driver ent opens as "sqlite3". sql.Register
// panics on a second registration of one name, so a test binary that opens
// more than one database needs this to run once.
func registerDriver() {
	registerDriverOnce.Do(func() {
		sql.Register("sqlite3", &sqlite.Driver{})
	})
}

// Path resolves the installation's existing metrics database location.
func Path() (string, error) {
	dataDir, err := utils.InstallationDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dataDir, dbFileName), nil
}

// Open initializes a database at a resolved installation path.
func Open(ctx context.Context, dbPath string) (*ent.Client, error) {
	// O_CREATE at 0750 is the point: the sqlite driver would create the file at 0644.
	dbFile, err := os.OpenFile(dbPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0750)
	if err != nil {
		return nil, fmt.Errorf("open database file: %w", err)
	}
	if err := dbFile.Close(); err != nil {
		return nil, fmt.Errorf("close database file: %w", err)
	}

	registerDriver()

	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	err = RunMigration(dbPath, ctx)
	if err != nil {
		return nil, fmt.Errorf("migrate database: %w", err)
	}

	dbManager := NewDBClientManager(dbPath)
	client, err := dbManager.GetClient()
	if err != nil {
		return nil, fmt.Errorf("open database client: %w", err)
	}

	return client, nil
}
