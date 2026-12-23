package db

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/alpacax/alpamon/v2/internal/sqlitedsn"
	"github.com/alpacax/alpamon/v2/pkg/db/ent"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/glebarez/go-sqlite"
	"github.com/rs/zerolog/log"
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

func InitDB() *ent.Client {
	dbPath, err := Path()
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to resolve database path.")
		return nil
	}
	client, err := Open(context.Background(), dbPath)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to initialize database.")
	}
	return client
}

// Path resolves the installation's existing metrics database location.
func Path() (string, error) {
	dataDir, err := utils.InstallationDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dataDir, dbFileName), nil
}

// OpenReadOnly opens the database at path as it is, also while the daemon uses it.
func OpenReadOnly(path string) (*ent.Client, error) {
	registerDriver()
	return ent.Open("sqlite3", sqlitedsn.File(path)+"?mode=ro")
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

func InitTestDB(path string) *ent.Client {
	dbPath, _ := filepath.Abs(path)
	dbFile, err := os.OpenFile(dbPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0750)
	if err != nil {
		log.Error().Err(err).Msgf("failed to open test db file: %v.", err)
		_, _ = fmt.Fprintf(os.Stderr, "Failed to open test db file: %v\n", err)
		os.Exit(1)
	}
	_ = dbFile.Close() // On Windows an open handle blocks TearDownSuite's os.Remove.

	registerDriver()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	err = RunMigration(dbPath, ctx)
	if err != nil {
		log.Error().Err(err).Msgf("failed to migrate test db: %v.", err)
		os.Exit(1)
	}

	dbManager := NewDBClientManager(dbPath)
	client, err := dbManager.GetClient()
	if err != nil {
		log.Error().Err(err).Msgf("failed to get db client: %v.", err)
		os.Exit(1)
	}

	return client
}
