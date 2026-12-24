package identity

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/db/ent"
	"github.com/alpacax/alpamon/v2/pkg/db/ent/identityrecord"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/google/uuid"
)

// maxProposals bounds the keys kept between two admissions.
const maxProposals = 16

// ErrTooManyProposals means that the list of proposed keys is full until an
// admission ends it.
var ErrTooManyProposals = errors.New("too many proposed keys since the last admission")

// ErrNotBound means the store holds no identity for that server.
var ErrNotBound = errors.New("no identity is bound to this server")

// ErrReplaced means an approved claim gave this installation another server in
// place of that one.
var ErrReplaced = errors.New("this installation now has another server identity")

// Binding is the identity this installation holds for one protected server.
type Binding struct {
	ServerID    string
	WorkspaceID string
	// Keys are the keys to connect with, in the order to try them: the proposed
	// ones, newest first, then the last one the server admitted.
	Keys []Key
	// Candidate is the key proposed while another installation held the primary
	// connection. It only recovers a claim and never opens a connection.
	Candidate *Key
	CaseID    string
	// RegisteredOn is the host that registered the server, until the first admission.
	// Another host must not connect with a registration that it copied.
	RegisteredOn *Fingerprint
	// Recovery is set after the server refused every other key. The server accepts
	// it only once an administrator entered it as the key of the original server.
	Recovery *RecoveryKey
	// Activating is set once the claim was approved and this installation began to
	// take over its server. The candidate key must stay then.
	Activating bool
	SkipCloud  bool
}

// RecoveryKey is a key with the host that made it. No other host may use it.
type RecoveryKey struct {
	Key
	Host Fingerprint
}

// Handoff is the server and credential that an approved claim gave to this
// installation, until FinishHandoff.
type Handoff struct {
	// ServerURL is where the claim was approved.
	ServerURL string
	// SourceID is the server that the configuration names until it holds this one.
	SourceID string
	ServerID string
	Secret   string
}

// ErrOtherServer means that a handoff does not belong in the configuration.
var ErrOtherServer = errors.New("the configuration names another server now")

// SavedIn decides what conf, the configuration at path, means for this handoff. It
// holds the credential already, or it is the one to put it into. Any other is of
// another server and gets KeptApart.
func (h Handoff) SavedIn(path string, conf config.ServerConfig) (bool, error) {
	switch {
	case config.NormalizeServerURL(conf.URL) != h.ServerURL:
	case conf.ID == h.ServerID && conf.Key == h.Secret:
		return true, nil
	case conf.ID == h.SourceID:
		return false, nil
	}
	return false, h.KeptApart(path)
}

// KeptApart is the error for a configuration at path that names another server.
func (h Handoff) KeptApart(path string) error {
	return fmt.Errorf("%w: %s keeps its credential, and this host still stores the new one. "+
		"To use it, put the file with url = %s and id = %s back and start Alpamon again", ErrOtherServer, path, h.ServerURL, h.SourceID)
}

// BindRegistration completes a sealed registration and binds its key to the
// server that it created. The registration stays pending until AcceptKey. A retry
// with the same result changes nothing.
func (s *Store) BindRegistration(ctx context.Context, attempt, workspaceID, serverID string, skipCloud bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return ErrStoreClosed
	}
	if !validID(workspaceID) || !validID(serverID) {
		return errors.New("invalid server binding")
	}
	return s.inTx(ctx, func(tx *ent.Tx) error {
		row, err := tx.IdentityRecord.Get(ctx, attempt)
		if err != nil {
			return fmt.Errorf("read registration attempt: %w", err)
		}
		if !isRegistrationScope(row.Scope) || row.State != identityrecord.StateSealed {
			return errors.New("registration attempt is not sealed")
		}
		existing, err := tx.IdentityBinding.Get(ctx, serverID)
		if err == nil {
			if existing.WorkspaceID == workspaceID && row.Scope == registrationScope+"/"+row.ID {
				return nil
			}
			return errors.New("the server is already bound to another registration")
		}
		if !ent.IsNotFound(err) {
			return err
		}
		if err := row.Update().SetScope(registrationScope + "/" + row.ID).ClearWorkspaceID().Exec(ctx); err != nil {
			return err
		}
		return tx.IdentityBinding.Create().SetID(serverID).SetWorkspaceID(workspaceID).
			SetActiveRecord(row.ID).SetSkipCloud(skipCloud).SetUnconfigured(true).Exec(ctx)
	})
}

// Binding returns the identity bound to serverID, or ErrNotBound.
func (s *Store) Binding(ctx context.Context, serverID string) (Binding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.binding(ctx, serverID)
	if err != nil {
		return Binding{}, err
	}
	result := Binding{
		ServerID: row.ID, WorkspaceID: row.WorkspaceID, CaseID: row.CaseID, SkipCloud: row.SkipCloud,
	}
	records := append(slices.Clone(row.ProposedRecords), "")
	slices.Reverse(records)
	records = append(records[1:], row.ActiveRecord)
	for _, record := range records {
		key, err := s.recordKey(ctx, record)
		if err != nil {
			return Binding{}, err
		}
		result.Keys = append(result.Keys, key)
	}
	if row.CandidateRecord != "" {
		key, err := s.recordKey(ctx, row.CandidateRecord)
		if err != nil {
			return Binding{}, err
		}
		result.Candidate = &key
	}
	if row.RecoveryRecord != "" {
		result.Recovery = &RecoveryKey{}
		if result.Recovery.Key, err = s.recordKey(ctx, row.RecoveryRecord); err != nil {
			return Binding{}, err
		}
		if err := json.Unmarshal([]byte(row.RecoveryHost), &result.Recovery.Host); err != nil {
			return Binding{}, errors.Join(errCorruptStore, err)
		}
		record, err := s.client.IdentityRecord.Get(ctx, row.RecoveryRecord)
		if err != nil {
			return Binding{}, err
		}
		result.Recovery.Host.Evidence = s.savedEvidence(record)
	}
	if row.Unconfigured {
		record, err := s.client.IdentityRecord.Get(ctx, row.ActiveRecord)
		if err != nil {
			return Binding{}, errors.Join(errCorruptStore, err)
		}
		material, err := s.readMaterial(record)
		if err != nil {
			return Binding{}, err
		}
		defer clear(material)
		registration, err := s.sealed(record, material)
		if err != nil {
			return Binding{}, err
		}
		result.RegisteredOn = &registration.Fingerprint
	}
	if row.CaseID != "" {
		result.Activating, err = s.client.IdentityRecord.Query().Where(identityrecord.ScopeEQ("handoff/" + row.CaseID)).Exist(ctx)
		if err != nil {
			return Binding{}, err
		}
	}
	return result, nil
}

// ProposeIncumbent journals the key to propose in answer to one probe. Without
// fresh it returns the newest proposal, which concurrent probes share. A copy of
// this store may already hold an older proposal, so other probes need a new key.
// The server may have accepted any key on the list, so none is dropped before an
// admission. With last the list is full, and a fresh probe gets ErrTooManyProposals.
func (s *Store) ProposeIncumbent(ctx context.Context, serverID, probe string, fresh bool) (key Key, last bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.binding(ctx, serverID)
	if err != nil {
		return Key{}, false, err
	}
	if !validID(probe) {
		return Key{}, false, errors.New("invalid probe ID")
	}
	count := len(row.ProposedRecords)
	if count > 0 && !fresh {
		key, err = s.recordKey(ctx, row.ProposedRecords[count-1])
		return key, count >= maxProposals, err
	}
	if count >= maxProposals {
		return Key{}, true, ErrTooManyProposals
	}
	record, key, err := s.prepareKey(ctx, "incumbent/"+probe)
	if err != nil || slices.Contains(row.ProposedRecords, record) {
		return key, false, err
	}
	if err := row.Update().AppendProposedRecords([]string{record}).Exec(ctx); err != nil {
		return Key{}, false, fmt.Errorf("commit proposed key: %w", err)
	}
	return key, count+1 >= maxProposals, nil
}

// ProposeCandidate journals the key to propose on a restricted connection. It
// stays the same until an admission or DropClaim, so a claim is found again.
func (s *Store) ProposeCandidate(ctx context.Context, serverID, probe string) (Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.binding(ctx, serverID)
	if err != nil {
		return Key{}, err
	}
	if row.CandidateRecord != "" {
		return s.recordKey(ctx, row.CandidateRecord)
	}
	if !validID(probe) {
		return Key{}, errors.New("invalid probe ID")
	}
	record, key, err := s.prepareKey(ctx, "candidate/"+probe)
	if err != nil {
		return Key{}, err
	}
	if err := row.Update().SetCandidateRecord(record).Exec(ctx); err != nil {
		return Key{}, fmt.Errorf("commit candidate key: %w", err)
	}
	return key, nil
}

// NewRecoveryKey saves a new recovery key of this host in place of an earlier one.
func (s *Store) NewRecoveryKey(ctx context.Context, serverID string, host Fingerprint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.binding(ctx, serverID)
	if err != nil {
		return err
	}
	fingerprint, err := json.Marshal(host)
	if err != nil {
		return err
	}
	// The scope is one that a released agent accepts, so that it still starts after a
	// downgrade.
	record, _, err := s.prepareKey(ctx, "incumbent/"+uuid.NewString())
	if err != nil {
		return err
	}
	evidence, err := s.saveEvidence(record, host.Evidence)
	if err != nil {
		return errors.Join(err, s.purge(ctx))
	}
	if err := s.client.IdentityRecord.UpdateOneID(record).SetHostEvidence(evidence).Exec(ctx); err != nil {
		return fmt.Errorf("save the host of the recovery key: %w", err)
	}
	if err := row.Update().SetRecoveryRecord(record).SetRecoveryHost(string(fingerprint)).Exec(ctx); err != nil {
		return fmt.Errorf("commit recovery key: %w", err)
	}
	return s.purge(ctx)
}

// DropRecoveryKey forgets the recovery key, if there is one.
func (s *Store) DropRecoveryKey(ctx context.Context, serverID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.binding(ctx, serverID)
	if err != nil || row.RecoveryRecord == "" {
		return err
	}
	if err := row.Update().ClearRecoveryRecord().ClearRecoveryHost().Exec(ctx); err != nil {
		return err
	}
	return s.purge(ctx)
}

// AcceptKey records that the server admitted key. It becomes the active key in
// the same write that ends the registration, every proposal and every claim. Until that write
// commits, all the keys stay and the next connection tries them again.
func (s *Store) AcceptKey(ctx context.Context, serverID string, key Key) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.binding(ctx, serverID)
	if err != nil {
		return err
	}
	if key.store != s || (key.recordID != row.ActiveRecord && key.recordID != row.RecoveryRecord && !slices.Contains(row.ProposedRecords, key.recordID)) {
		return errors.New("the admitted key is not one of this server")
	}
	if key.recordID == row.ActiveRecord && len(row.ProposedRecords) == 0 && row.CandidateRecord == "" &&
		row.CaseID == "" && row.RecoveryRecord == "" && !row.Unconfigured {
		return nil
	}
	err = row.Update().SetActiveRecord(key.recordID).SetProposedRecords([]string{}).
		ClearCandidateRecord().ClearCaseID().ClearRecoveryRecord().ClearRecoveryHost().SetUnconfigured(false).Exec(ctx)
	if err != nil {
		return fmt.Errorf("commit admitted key: %w", err)
	}
	return s.purge(ctx)
}

// SetCase journals the claim that this installation waits on. An empty ID
// forgets it and keeps the candidate key.
func (s *Store) SetCase(ctx context.Context, serverID, caseID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.binding(ctx, serverID)
	if err != nil {
		return err
	}
	if caseID == row.CaseID {
		return nil
	}
	update := row.Update().SetCaseID(caseID)
	if caseID == "" {
		update.ClearCaseID()
	} else if !validID(caseID) {
		return errors.New("invalid claim ID")
	}
	return update.Exec(ctx)
}

// DropClaim forgets the claim and its key, so that the next probe proposes a
// new one.
func (s *Store) DropClaim(ctx context.Context, serverID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.binding(ctx, serverID)
	if err != nil {
		return err
	}
	if err := row.Update().ClearCaseID().ClearCandidateRecord().Exec(ctx); err != nil {
		return err
	}
	return s.purge(ctx)
}

// CommitHandoff puts the server that the approved claim gave to this installation
// in place of the source. That is a new server, or the source itself when this
// installation replaces the previous one. The same write clears the work buffered
// for the source. The configuration is written after it, from PendingHandoff.
func (s *Store) CommitHandoff(ctx context.Context, serverURL, sourceID, targetID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.binding(ctx, sourceID)
	if err != nil {
		return err
	}
	if !validID(targetID) || row.CaseID == "" || row.CandidateRecord == "" {
		return errors.New("no claim to hand off")
	}
	secret, err := s.client.IdentityRecord.Query().Where(identityrecord.ScopeEQ("handoff/" + row.CaseID)).Only(ctx)
	if err != nil {
		return fmt.Errorf("read handoff secret: %w", err)
	}
	return s.inTx(ctx, func(tx *ent.Tx) error {
		source := tx.IdentityBinding.UpdateOneID(sourceID).SetProposedRecords([]string{}).ClearCandidateRecord().ClearCaseID().
			ClearRecoveryRecord().ClearRecoveryHost().SetUnconfigured(false)
		if targetID == sourceID {
			source.SetActiveRecord(row.CandidateRecord).SetSecretRecord(secret.ID).SetHandoffURL(serverURL).SetHandoffSource(sourceID)
		} else {
			source.SetActiveRecord("").ClearSecretRecord().ClearHandoffURL().ClearHandoffSource().SetReplacedBy(targetID)
			err := tx.IdentityBinding.Create().SetID(targetID).SetWorkspaceID(row.WorkspaceID).
				SetActiveRecord(row.CandidateRecord).SetSecretRecord(secret.ID).SetHandoffURL(serverURL).SetHandoffSource(sourceID).
				SetSkipCloud(row.SkipCloud).Exec(ctx)
			if err != nil {
				return err
			}
		}
		if err := source.Exec(ctx); err != nil {
			return err
		}
		return clearBufferedWork(ctx, tx)
	})
}

// PendingHandoff returns the server and credential that belong in a configuration
// which names serverID, while the store holds them. It fails with ErrReplaced when
// serverID was replaced and the credential of its successor is no longer here.
func (s *Store) PendingHandoff(ctx context.Context, serverID string) (Handoff, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return Handoff{}, false, ErrStoreClosed
	}
	if serverID == "" || s.unusable {
		return Handoff{}, false, nil
	}
	row, err := s.client.IdentityBinding.Get(ctx, serverID)
	if ent.IsNotFound(err) {
		return Handoff{}, false, nil
	}
	seen := map[string]bool{}
	for err == nil && row.ReplacedBy != "" && !seen[row.ID] {
		seen[row.ID] = true
		row, err = s.client.IdentityBinding.Get(ctx, row.ReplacedBy)
	}
	if err != nil {
		return Handoff{}, false, fmt.Errorf("read server binding: %w", err)
	}
	if row.SecretRecord == "" {
		if row.ID != serverID {
			return Handoff{}, false, fmt.Errorf("%w: %s replaced %s", ErrReplaced, row.ID, serverID)
		}
		return Handoff{}, false, nil
	}
	record, err := s.client.IdentityRecord.Get(ctx, row.SecretRecord)
	if err != nil {
		return Handoff{}, false, errors.Join(errCorruptStore, err)
	}
	material, err := s.readMaterial(record)
	if err != nil {
		return Handoff{}, false, err
	}
	defer clear(material)
	source := row.HandoffSource
	if row.ID != serverID {
		source = serverID
	}
	return Handoff{
		ServerURL: row.HandoffURL, SourceID: source, ServerID: row.ID, Secret: base64.RawURLEncoding.EncodeToString(material),
	}, true, nil
}

// FinishHandoff deletes the credential from PendingHandoff. Call it only when
// the configuration holds it for good.
func (s *Store) FinishHandoff(ctx context.Context, serverID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.binding(ctx, serverID)
	if err != nil {
		return err
	}
	if err := row.Update().ClearSecretRecord().ClearHandoffURL().ClearHandoffSource().Exec(ctx); err != nil {
		return err
	}
	return s.purge(ctx)
}

func (s *Store) binding(ctx context.Context, serverID string) (*ent.IdentityBinding, error) {
	if s.lock == nil {
		return nil, ErrStoreClosed
	}
	if s.unusable {
		return nil, ErrNotBound
	}
	row, err := s.client.IdentityBinding.Get(ctx, serverID)
	if ent.IsNotFound(err) {
		return nil, ErrNotBound
	}
	if err != nil {
		return nil, fmt.Errorf("read server binding: %w", err)
	}
	if row.ReplacedBy != "" {
		return nil, fmt.Errorf("%w: %s replaced %s", ErrReplaced, row.ReplacedBy, serverID)
	}
	return row, nil
}

func (s *Store) prepareKey(ctx context.Context, scope string) (string, Key, error) {
	row, material, err := s.prepare(ctx, scope)
	if err != nil {
		return "", Key{}, err
	}
	defer clear(material)
	return row.ID, s.keyFromSeed(row.ID, material), nil
}

func (s *Store) recordKey(ctx context.Context, record string) (Key, error) {
	row, err := s.client.IdentityRecord.Get(ctx, record)
	if ent.IsNotFound(err) {
		return Key{}, errCorruptStore
	}
	if err != nil {
		return Key{}, err
	}
	material, err := s.readMaterial(row)
	if err != nil {
		return Key{}, err
	}
	defer clear(material)
	if material == nil {
		return Key{}, errCorruptStore
	}
	return s.keyFromSeed(row.ID, material[:ed25519.SeedSize]), nil
}

func (s *Store) inTx(ctx context.Context, work func(*ent.Tx) error) error {
	tx, err := s.client.Tx(ctx)
	if err != nil {
		return err
	}
	if err := work(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// purge deletes role keys and handoff secrets that no binding names any more. A
// record returns to reserved before its file goes, a state recovery accepts.
func (s *Store) purge(ctx context.Context) error {
	bindings, err := s.client.IdentityBinding.Query().All(ctx)
	if err != nil {
		return err
	}
	used := make(map[string]bool)
	for _, row := range bindings {
		for _, record := range append(row.ProposedRecords, row.ActiveRecord, row.CandidateRecord, row.SecretRecord, row.RecoveryRecord) {
			used[record] = true
		}
		// The secret of an activation whose reply was lost has to be sent again.
		used["handoff/"+row.CaseID] = true
	}
	records, err := s.client.IdentityRecord.Query().All(ctx)
	if err != nil {
		return err
	}
	for _, row := range records {
		kind, _, _ := strings.Cut(row.Scope, "/")
		if (kind != "incumbent" && kind != "candidate" && kind != "handoff") || used[row.ID] || used[row.Scope] {
			continue
		}
		if err := s.discard(ctx, row); err != nil {
			return err
		}
	}
	return nil
}

// discard deletes a prepared record with its file.
func (s *Store) discard(ctx context.Context, row *ent.IdentityRecord) error {
	if err := row.Update().SetState(identityrecord.StateReserved).ClearMaterialDigest().Exec(ctx); err != nil {
		return err
	}
	if err := s.files.Remove(row.ID + ".material"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := utils.SyncDirectory(s.files.Name()); err != nil {
		return fmt.Errorf("sync deleted proof material: %w", err)
	}
	return s.client.IdentityRecord.DeleteOne(row).Exec(ctx)
}

func clearBufferedWork(ctx context.Context, tx *ent.Tx) error {
	for _, remove := range []func(context.Context) (int, error){
		tx.AccessEventOutbox.Delete().Exec,
		tx.CPU.Delete().Exec, tx.HourlyCPUUsage.Delete().Exec,
		tx.Memory.Delete().Exec, tx.HourlyMemoryUsage.Delete().Exec,
		tx.DiskIO.Delete().Exec, tx.HourlyDiskIO.Delete().Exec,
		tx.DiskUsage.Delete().Exec, tx.HourlyDiskUsage.Delete().Exec,
		tx.Traffic.Delete().Exec, tx.HourlyTraffic.Delete().Exec,
	} {
		if _, err := remove(ctx); err != nil {
			return err
		}
	}
	return nil
}
