package identity

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/db"
	"github.com/alpacax/alpamon/v2/pkg/db/ent/identitybinding"
	"github.com/alpacax/alpamon/v2/pkg/db/ent/identityrecord"
)

// View reads an installation without its lock, also while the daemon holds it.
// It changes nothing.
type View struct {
	path  string
	store *Store
	// unused is set when no key was ever kept here. A database that cannot be read
	// then says nothing about an identity.
	unused bool
}

// OpenView opens the database at path for reading. Without one the view is empty.
func OpenView(path string) (*View, error) {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &View{}, nil
		}
		return nil, err
	}
	names, err := os.ReadDir(filepath.Join(filepath.Dir(path), materialDirName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	client, err := db.OpenReadOnly(path)
	if err != nil {
		return nil, err
	}
	return &View{path: path, store: &Store{client: client, lock: &installationLock{}}, unused: len(names) == 0}, nil
}

// Close must follow the last use of a key that the view returned.
func (v *View) Close() error {
	if v.store == nil {
		return nil
	}
	err := v.store.client.Close()
	if v.store.files != nil {
		err = errors.Join(err, v.store.files.Close())
	}
	v.store.lock, v.store = nil, nil
	return err
}

// Protected reports whether this installation holds an identity for serverID.
func (v *View) Protected(ctx context.Context, serverID string) (bool, error) {
	if v.store == nil {
		return false, nil
	}
	return v.known(v.store.client.IdentityBinding.Query().Where(identitybinding.IDEQ(serverID)).Exist(ctx))
}

// Unconfigured reports whether the server never admitted the registration of
// serverID.
func (v *View) Unconfigured(ctx context.Context, serverID string) (bool, error) {
	if v.store == nil {
		return false, nil
	}
	return v.known(v.store.client.IdentityBinding.Query().
		Where(identitybinding.IDEQ(serverID), identitybinding.Unconfigured(true)).Exist(ctx))
}

// Unfinished reports whether a registration in some workspace is pending.
func (v *View) Unfinished(ctx context.Context) (bool, error) {
	if v.store == nil {
		return false, nil
	}
	sent, err := v.known(v.store.client.IdentityRecord.Query().
		Where(identityrecord.WorkspaceIDNotNil(), identityrecord.WorkspaceIDNEQ("")).Exist(ctx))
	if sent || err != nil {
		return sent, err
	}
	return v.known(v.store.client.IdentityBinding.Query().Where(identitybinding.Unconfigured(true)).Exist(ctx))
}

// Registration returns the binding of a server that was never admitted, and its
// registration.
func (v *View) Registration(ctx context.Context, serverID string) (Binding, PendingRegistration, error) {
	binding, err := v.Binding(ctx, serverID)
	if err != nil {
		return Binding{}, PendingRegistration{}, err
	}
	pending, found, err := v.store.PendingRegistration(ctx, binding.WorkspaceID)
	if err == nil && (!found || pending.ServerID != serverID) {
		err = errors.New("the registration of this server is not pending")
	}
	return binding, pending, err
}

// known takes a database from before these tables and columns as an empty one.
func (v *View) known(found bool, err error) (bool, error) {
	if err != nil && (v.unused || strings.Contains(err.Error(), "no such table") || strings.Contains(err.Error(), "no such column")) {
		return false, nil
	}
	return found, err
}

// Binding returns the identity bound to serverID, or ErrNotBound. Its keys sign
// until Close.
func (v *View) Binding(ctx context.Context, serverID string) (Binding, error) {
	bound, err := v.Protected(ctx, serverID)
	if err != nil {
		return Binding{}, err
	}
	if !bound {
		return Binding{}, ErrNotBound
	}
	if err := v.openFiles(); err != nil {
		return Binding{}, err
	}
	return v.store.Binding(ctx, serverID)
}

func (v *View) openFiles() error {
	if v.store.files != nil {
		return nil
	}
	path, err := resolveInstallationPath(v.path)
	if err != nil {
		return fmt.Errorf("resolve installation path: %w", err)
	}
	if err := checkDatabaseFile(path); err != nil {
		return err
	}
	v.store.files, err = openExistingFiles(filepath.Dir(path))
	return err
}

// CheckHandoff fails with ErrOtherServer when this host stores a new credential that
// does not belong in the configuration at path, which holds server. The agent does
// not start then.
func (v *View) CheckHandoff(ctx context.Context, path string, server *config.ServerConfig) error {
	bound, err := v.Protected(ctx, server.ID)
	if err != nil || !bound {
		return err
	}
	if err := v.openFiles(); err != nil {
		return err
	}
	handoff, found, err := v.store.PendingHandoff(ctx, server.ID)
	if errors.Is(err, ErrReplaced) {
		return nil
	}
	if err == nil && found {
		_, err = handoff.SavedIn(path, *server)
	}
	return err
}
