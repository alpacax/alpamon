package identity

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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

// Unconfigured reports whether the agent never started with serverID since its
// registration.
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

// Registration returns the binding of a server that the agent never started with,
// and the fingerprint of the host that registered it.
func (v *View) Registration(ctx context.Context, serverID string) (Binding, Fingerprint, error) {
	binding, err := v.Binding(ctx, serverID)
	if err != nil {
		return Binding{}, Fingerprint{}, err
	}
	pending, found, err := v.store.PendingRegistration(ctx, binding.WorkspaceID)
	if err == nil && (!found || pending.ServerID != serverID) {
		err = errors.New("the registration of this server is not pending")
	}
	return binding, pending.Fingerprint, err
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
	if v.store.files == nil {
		path, err := resolveInstallationPath(v.path)
		if err != nil {
			return Binding{}, fmt.Errorf("resolve installation path: %w", err)
		}
		if err := checkDatabaseFile(path); err != nil {
			return Binding{}, err
		}
		if v.store.files, err = openExistingFiles(filepath.Dir(path)); err != nil {
			return Binding{}, err
		}
	}
	return v.store.Binding(ctx, serverID)
}
