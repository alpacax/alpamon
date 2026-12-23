package identity

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/alpacax/alpamon/v2/pkg/db/ent"
	"github.com/alpacax/alpamon/v2/pkg/db/ent/identitybinding"
	"github.com/alpacax/alpamon/v2/pkg/db/ent/identityrecord"
)

// PendingRegistration is a registration whose result is unknown, or that the
// server has not admitted yet. ServerID is empty until the result is known.
type PendingRegistration struct {
	Attempt
	Name        string
	Tags        map[string]string
	Fingerprint Fingerprint
	ServerID    string
}

// pendingBinding selects the registrations that the server never admitted and that
// can still be finished.
var pendingBinding = identitybinding.And(identitybinding.Unconfigured(true), identitybinding.GivenUp(false))

// NewRegistration prepares an attempt that shares nothing with an earlier one. An
// attempt that was never sent can sit in every copy of a disk, so it is not reused.
func (s *Store) NewRegistration(ctx context.Context) (Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return Attempt{}, ErrStoreClosed
	}
	previous, err := s.client.IdentityRecord.Query().Where(identityrecord.ScopeEQ(registrationScope)).Only(ctx)
	switch {
	case ent.IsNotFound(err):
		err = nil
	case err != nil:
	case previous.State == identityrecord.StateSealed:
		err = previous.Update().SetScope(registrationScope + "/" + previous.ID).Exec(ctx)
	default:
		err = s.discard(ctx, previous)
	}
	if err != nil {
		return Attempt{}, fmt.Errorf("end the previous registration attempt: %w", err)
	}
	row, material, err := s.prepare(ctx, registrationScope)
	if err != nil {
		return Attempt{}, err
	}
	defer clear(material)
	return s.attemptFrom(row.ID, material, false), nil
}

// PendingRegistration returns the registration to finish in a workspace, if any.
func (s *Store) PendingRegistration(ctx context.Context, workspaceID string) (PendingRegistration, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return PendingRegistration{}, false, ErrStoreClosed
	}
	var result PendingRegistration
	var row *ent.IdentityRecord
	binding, err := s.client.IdentityBinding.Query().
		Where(identitybinding.WorkspaceIDEQ(workspaceID), pendingBinding).First(ctx)
	switch {
	case err == nil:
		result.ServerID = binding.ID
		row, err = s.client.IdentityRecord.Get(ctx, binding.ActiveRecord)
	case ent.IsNotFound(err):
		row, err = s.client.IdentityRecord.Query().Where(identityrecord.WorkspaceIDEQ(workspaceID)).Only(ctx)
		if ent.IsNotFound(err) {
			return PendingRegistration{}, false, nil
		}
	}
	if err != nil {
		return PendingRegistration{}, false, err
	}
	material, err := s.readMaterial(row)
	if err != nil {
		return PendingRegistration{}, false, err
	}
	defer clear(material)
	registration, err := s.sealed(row, material)
	if err != nil {
		return PendingRegistration{}, false, err
	}
	result.Name, result.Tags, result.Fingerprint = registration.Name, registration.Tags, registration.Fingerprint
	result.Attempt = s.attemptFrom(row.ID, material, true)
	return result, true, nil
}

// sealed returns what a sealed attempt registers.
func (s *Store) sealed(row *ent.IdentityRecord, material []byte) (Registration, error) {
	body, registration, err := s.readBody(row, material)
	if err == nil && body == nil {
		err = errCorruptStore
	}
	clear(body)
	registration.Fingerprint.Evidence = decodeEvidence(row.HostEvidence)
	return registration, err
}

// AbandonRegistration gives up a pending registration. Its record stays, but it
// is never sent or configured again. A server that it has still belongs to the host
// that registered.
func (s *Store) AbandonRegistration(ctx context.Context, attempt string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return ErrStoreClosed
	}
	return s.inTx(ctx, func(tx *ent.Tx) error {
		err := tx.IdentityBinding.Update().
			Where(identitybinding.ActiveRecordEQ(attempt), pendingBinding).SetGivenUp(true).Exec(ctx)
		if err != nil {
			return err
		}
		return tx.IdentityRecord.UpdateOneID(attempt).ClearWorkspaceID().Exec(ctx)
	})
}

// FinishRegistration ends a pending registration that the server never admitted. Its
// binding stays, and still belongs to the host that registered.
func (s *Store) FinishRegistration(ctx context.Context, serverID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.binding(ctx, serverID)
	if err != nil || !row.Unconfigured {
		return err
	}
	return row.Update().SetGivenUp(true).Exec(ctx)
}

// RegistrationSecret returns the credential that a sealed attempt registers.
func (s *Store) RegistrationSecret(ctx context.Context, attempt string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return "", ErrStoreClosed
	}
	row, err := s.client.IdentityRecord.Get(ctx, attempt)
	if err != nil {
		return "", fmt.Errorf("read registration attempt: %w", err)
	}
	if !isRegistrationScope(row.Scope) || row.State != identityrecord.StateSealed {
		return "", errors.New("registration attempt is not sealed")
	}
	material, err := s.readMaterial(row)
	if err != nil {
		return "", err
	}
	defer clear(material)
	return base64.RawURLEncoding.EncodeToString(material[len(material)-32:]), nil
}
