package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/alpacax/alpamon/v2/pkg/db"
	"github.com/alpacax/alpamon/v2/pkg/db/ent"
	"github.com/alpacax/alpamon/v2/pkg/db/ent/identityrecord"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

const (
	registrationScope   = "registration"
	installationScope   = "installation"
	maxRegistrationBody = 1 << 20
)

var (
	errCorruptStore = errors.New("corrupt protected identity store")
	// ErrStoreClosed indicates that this process no longer owns the identity store.
	ErrStoreClosed = errors.New("identity store is closed")
)

// Key identifies a locally generated Ed25519 key. The store must still be
// open to sign with it.
type Key struct {
	PublicKey string
	store     *Store
	recordID  string
}

func (k Key) SignProof(ctx context.Context, proof Proof) (string, error) {
	return k.sign(ctx, func(row *ent.IdentityRecord, material []byte, private ed25519.PrivateKey) (string, error) {
		if proof.Purpose == "register" {
			if !isRegistrationScope(row.Scope) || row.State != identityrecord.StateSealed || proof.SubjectID != row.ID {
				return "", errors.New("proof does not match a sealed registration attempt")
			}
			body, registration, err := k.store.readBody(row, material)
			if err != nil {
				return "", err
			}
			defer clear(body)
			if proof.RegistrationBody != nil && !bytes.Equal(proof.RegistrationBody, body) {
				return "", errors.New("proof body differs from the registration journal")
			}
			proof.Fingerprint = registration.Fingerprint
			proof.RegistrationBody = body
		}
		return proof.Sign(private)
	})
}

func (k Key) SignChallenge(ctx context.Context, challenge ChallengeIssuance) (string, error) {
	return k.sign(ctx, func(_ *ent.IdentityRecord, _ []byte, private ed25519.PrivateKey) (string, error) {
		message, err := challenge.Transcript()
		if err != nil {
			return "", err
		}
		return base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, message)), nil
	})
}

func (k Key) sign(ctx context.Context, sign func(*ent.IdentityRecord, []byte, ed25519.PrivateKey) (string, error)) (string, error) {
	if k.store == nil {
		return "", ErrStoreClosed
	}
	k.store.mu.Lock()
	defer k.store.mu.Unlock()
	if k.store.lock == nil {
		return "", ErrStoreClosed
	}
	row, err := k.store.client.IdentityRecord.Get(ctx, k.recordID)
	if err != nil {
		return "", err
	}
	material, err := k.store.readMaterial(row)
	if err != nil {
		return "", err
	}
	defer clear(material)
	if len(material) < ed25519.SeedSize {
		return "", errCorruptStore
	}
	private := ed25519.NewKeyFromSeed(material[:ed25519.SeedSize])
	defer clear(private)
	return sign(row, material, private)
}

// Registration contains the caller-supplied part of a protected registration.
type Registration struct {
	Name        string
	Platform    string
	Fingerprint Fingerprint
	Tags        map[string]string
	Intent      string
	// WorkspaceID names the workspace that issued the challenge. With it the
	// attempt stays pending there until it is bound or abandoned.
	WorkspaceID string
}

type registrationBody struct {
	Name              string            `json:"name"`
	Platform          string            `json:"platform"`
	Tags              map[string]string `json:"tags"`
	Fingerprint       Fingerprint       `json:"host_fingerprint"`
	Attempt           string            `json:"registration_attempt"`
	ProspectiveSecret json.RawMessage   `json:"prospective_secret"`
	Intent            string            `json:"intent,omitempty"`
}

// Attempt holds a committed registration key and its challenge commitment.
// Read the exact request bytes using Store.RegistrationBody after sealing.
type Attempt struct {
	ID string
	Key
	ClientNonce string
	Sealed      bool
}

// Store owns the installation lock, proof journal, and shared local database.
// Its journal methods serialize state transitions with Close.
type Store struct {
	mu     sync.Mutex
	lock   *installationLock
	files  *os.Root
	client *ent.Client
	// unusable is set when the identity tables are broken and nothing was ever
	// kept in them. No server is bound then, and none can be.
	unusable bool
}

// Open resolves and locks the same installation database path as db.InitDB.
func Open(ctx context.Context) (*Store, error) {
	path, err := db.Path()
	if err != nil {
		return nil, fmt.Errorf("resolve installation database: %w", err)
	}
	return OpenAt(ctx, path)
}

// OpenAt opens an installation at an already resolved absolute database path.
func OpenAt(ctx context.Context, path string) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("installation database path must be absolute")
	}
	path, err := resolveInstallationPath(path)
	if err != nil {
		return nil, fmt.Errorf("resolve installation path: %w", err)
	}
	root := filepath.Dir(path)
	lock, err := acquireLock(root)
	if err != nil {
		return nil, err
	}
	store := &Store{lock: lock}
	for _, suffix := range []string{"", "-journal", "-wal", "-shm"} {
		if err := checkDatabaseFile(path + suffix); err != nil {
			return nil, errors.Join(err, store.Close())
		}
	}
	if err := checkMissingJournal(path); err != nil {
		return nil, errors.Join(err, store.Close())
	}
	store.client, err = db.Open(ctx, path)
	if err != nil {
		return nil, errors.Join(err, store.Close())
	}
	store.files, err = openProtectedFiles(root)
	if err != nil {
		return nil, errors.Join(err, store.Close())
	}
	if err := store.recover(ctx); err != nil {
		return nil, errors.Join(err, store.Close())
	}
	return store, nil
}

func checkMissingJournal(path string) error {
	_, err := os.Lstat(path)
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	root := filepath.Dir(path)
	directory := filepath.Join(root, materialDirName)
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: invalid identity directory %q", errCorruptStore, directory)
	}
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	_, err = dir.Readdirnames(1)
	closeErr := dir.Close()
	if errors.Is(err, io.EOF) {
		return closeErr
	}
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return fmt.Errorf("identity journal database %q is missing. Remove the identity directory %q and lock %q, or purge and reinstall Alpamon",
		path, directory, filepath.Join(root, lockFilename))
}

// Client supplies the existing metrics and outbox client to the daemon.
func (s *Store) Client() (*ent.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil, ErrStoreClosed
	}
	return s.client, nil
}

// Close releases the lock after the journal and database are closed.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return ErrStoreClosed
	}
	var err error
	if s.client != nil {
		err = s.client.Close()
	}
	if s.files != nil {
		err = errors.Join(err, s.files.Close())
	}
	lock := s.lock
	s.lock = nil
	s.files = nil
	s.client = nil
	return errors.Join(err, lock.Close())
}

// InstallationKey returns the durable, locally generated installation key.
func (s *Store) InstallationKey(ctx context.Context) (Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, material, err := s.prepare(ctx, installationScope)
	if err != nil {
		return Key{}, err
	}
	defer clear(material)
	return s.keyFromSeed(row.ID, material), nil
}

// PrepareRegistration persists the attempt, key and prospective secret before
// the challenge request. A retry returns the same commitment.
func (s *Store) PrepareRegistration(ctx context.Context) (Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, material, err := s.prepare(ctx, registrationScope)
	if err != nil {
		return Attempt{}, err
	}
	defer clear(material)
	return s.attemptFrom(row.ID, material, row.State == identityrecord.StateSealed), nil
}

// SealRegistration stores the exact bytes to send after the challenge supplies
// the fingerprint salt. An already sealed attempt cannot change its body.
func (s *Store) SealRegistration(ctx context.Context, id string, registration Registration) (Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return Attempt{}, ErrStoreClosed
	}
	row, err := s.client.IdentityRecord.Get(ctx, id)
	if err != nil {
		return Attempt{}, fmt.Errorf("read registration attempt: %w", err)
	}
	if row.Scope != registrationScope || row.State == identityrecord.StateReserved {
		return Attempt{}, errors.New("registration attempt is not prepared")
	}
	material, err := s.readMaterial(row)
	if err != nil {
		return Attempt{}, err
	}
	defer clear(material)
	body, err := registrationBytes(id, registration, material)
	if err != nil {
		return Attempt{}, err
	}
	defer clear(body)
	existing, _, err := s.readBody(row, material)
	if err != nil {
		return Attempt{}, err
	}
	defer clear(existing)
	if existing != nil && !bytes.Equal(existing, body) {
		return Attempt{}, errors.New("registration body differs from the journaled attempt")
	}
	if row.State != identityrecord.StateSealed {
		if registration.WorkspaceID != "" {
			if !validID(registration.WorkspaceID) {
				return Attempt{}, errors.New("invalid workspace ID")
			}
			pending, err := s.client.IdentityRecord.Query().Where(identityrecord.WorkspaceIDEQ(registration.WorkspaceID)).Exist(ctx)
			if err != nil {
				return Attempt{}, err
			}
			if pending {
				return Attempt{}, errors.New("another registration in this workspace is pending")
			}
		}
		evidence, err := s.saveEvidence(row.ID, registration.Fingerprint.Evidence)
		if err != nil {
			return Attempt{}, err
		}
		if existing == nil {
			if err := s.writeChecksummed(row.ID+".body", body); err != nil {
				return Attempt{}, err
			}
		}
		row, err = s.markSealed(ctx, row, body, registration.WorkspaceID, evidence)
		if err != nil {
			return Attempt{}, err
		}
	}
	return s.attemptFrom(row.ID, material, true), nil
}

// CompleteRegistration ends the active attempt after registration succeeds.
// The completed attempt keeps its key, secret and sealed body.
func (s *Store) CompleteRegistration(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return ErrStoreClosed
	}
	row, err := s.client.IdentityRecord.Get(ctx, id)
	if err != nil {
		return fmt.Errorf("read registration attempt: %w", err)
	}
	if !isRegistrationScope(row.Scope) || row.State != identityrecord.StateSealed {
		return errors.New("registration attempt is not sealed")
	}
	if row.Scope == registrationScope+"/"+row.ID {
		return nil
	}
	if row.Scope != registrationScope {
		return errCorruptStore
	}
	if err := row.Update().SetScope(registrationScope + "/" + row.ID).Exec(ctx); err != nil {
		return fmt.Errorf("complete registration attempt: %w", err)
	}
	return nil
}

// RegistrationBody returns the exact, committed body for a sealed attempt.
func (s *Store) RegistrationBody(ctx context.Context, id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil, ErrStoreClosed
	}
	row, err := s.client.IdentityRecord.Get(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("read registration attempt: %w", err)
	}
	if !isRegistrationScope(row.Scope) || row.State != identityrecord.StateSealed {
		return nil, errors.New("registration attempt is not sealed")
	}
	material, err := s.readMaterial(row)
	if err != nil {
		return nil, err
	}
	defer clear(material)
	body, _, err := s.readBody(row, material)
	return body, err
}

// ProposeRoleKey commits a fresh role key per primary assignment. Concurrent
// probes on the same incumbent assignment reuse its original proposal.
func (s *Store) ProposeRoleKey(ctx context.Context, role, assignment string) (Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return Key{}, ErrStoreClosed
	}
	if (role != "incumbent" && role != "candidate") || !validID(assignment) {
		return Key{}, errors.New("invalid role key scope")
	}
	row, material, err := s.prepare(ctx, role+"/"+assignment)
	if err != nil {
		return Key{}, err
	}
	defer clear(material)
	return s.keyFromSeed(row.ID, material), nil
}

// PrepareHandoff persists the prospective secret for one claim before use.
func (s *Store) PrepareHandoff(ctx context.Context, claim string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return "", ErrStoreClosed
	}
	if !validID(claim) {
		return "", errors.New("invalid claim ID")
	}
	_, material, err := s.prepare(ctx, "handoff/"+claim)
	if err != nil {
		return "", err
	}
	defer clear(material)
	secret := base64.RawURLEncoding.AppendEncode(nil, material)
	defer clear(secret)
	return string(secret), nil
}

func (s *Store) prepare(ctx context.Context, scope string) (*ent.IdentityRecord, []byte, error) {
	if s.lock == nil {
		return nil, nil, ErrStoreClosed
	}
	if s.unusable {
		return nil, nil, errCorruptStore
	}
	row, err := s.client.IdentityRecord.Query().Where(identityrecord.ScopeEQ(scope)).Only(ctx)
	if ent.IsNotFound(err) {
		id, uuidErr := uuid.NewRandom()
		if uuidErr != nil {
			return nil, nil, uuidErr
		}
		row, err = s.client.IdentityRecord.Create().SetID(id.String()).SetScope(scope).Save(ctx)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("reserve proof material: %w", err)
	}
	if row.State != identityrecord.StateReserved {
		material, err := s.readMaterial(row)
		return row, material, err
	}
	return s.prepareReserved(ctx, row)
}

func (s *Store) prepareReserved(ctx context.Context, row *ent.IdentityRecord) (*ent.IdentityRecord, []byte, error) {
	material, err := s.readMaterial(row)
	if err != nil {
		return nil, nil, err
	}
	if material == nil {
		material = make([]byte, materialSize(row.Scope))
		if _, err := rand.Read(material); err != nil {
			clear(material)
			return nil, nil, err
		}
		if err := s.writeChecksummed(row.ID+".material", material); err != nil {
			clear(material)
			return nil, nil, err
		}
	} else if err := utils.SyncDirectory(s.files.Name()); err != nil {
		clear(material)
		return nil, nil, fmt.Errorf("sync recovered proof material: %w", err)
	}
	digest := sha256.Sum256(material)
	row, err = row.Update().SetState(identityrecord.StatePrepared).SetMaterialDigest(digest[:]).Save(ctx)
	if err != nil {
		clear(material)
		return nil, nil, fmt.Errorf("commit proof material: %w", err)
	}
	return row, material, nil
}

func (s *Store) writeChecksummed(name string, data []byte) error {
	checksum := sha256.Sum256(data)
	blob := make([]byte, len(data)+len(checksum))
	copy(blob, data)
	copy(blob[len(data):], checksum[:])
	defer clear(blob)
	return writeProtected(s.files, name, blob)
}

func (s *Store) readMaterial(row *ent.IdentityRecord) ([]byte, error) {
	if !validID(row.ID) || !validScope(row.Scope, row.ID) {
		return nil, errCorruptStore
	}
	size := materialSize(row.Scope)
	blob, err := readProtected(s.files, row.ID+".material", size+sha256.Size)
	if errors.Is(err, os.ErrNotExist) && row.State == identityrecord.StateReserved {
		return nil, nil
	}
	if errors.Is(err, errProtectedOwnerMismatch) {
		return nil, err
	}
	if err != nil || len(blob) != size+sha256.Size {
		clear(blob)
		return nil, errCorruptStore
	}
	material, checksum := blob[:size], blob[size:]
	digest := sha256.Sum256(material)
	if !bytes.Equal(digest[:], checksum) ||
		(row.State != identityrecord.StateReserved && !bytes.Equal(digest[:], row.MaterialDigest)) {
		clear(blob)
		return nil, errCorruptStore
	}
	return material, nil
}

func (s *Store) readBody(row *ent.IdentityRecord, material []byte) ([]byte, Registration, error) {
	blob, err := readProtected(s.files, row.ID+".body", maxRegistrationBody+sha256.Size)
	if errors.Is(err, os.ErrNotExist) && row.State != identityrecord.StateSealed {
		return nil, Registration{}, nil
	}
	if errors.Is(err, errProtectedOwnerMismatch) {
		return nil, Registration{}, err
	}
	if err != nil || len(blob) <= sha256.Size || !isRegistrationScope(row.Scope) || row.State == identityrecord.StateReserved {
		clear(blob)
		return nil, Registration{}, errCorruptStore
	}
	body, checksum := blob[:len(blob)-sha256.Size], blob[len(blob)-sha256.Size:]
	digest := sha256.Sum256(body)
	if !bytes.Equal(digest[:], checksum) ||
		(row.State == identityrecord.StateSealed && !bytes.Equal(digest[:], row.BodyDigest)) {
		clear(blob)
		return nil, Registration{}, errCorruptStore
	}
	var stored registrationBody
	err = json.Unmarshal(body, &stored)
	defer clear(stored.ProspectiveSecret)
	if err != nil || stored.Attempt != row.ID || stored.Platform == "" ||
		stored.Fingerprint.Version != 1 || stored.Name == "" || stored.Tags == nil ||
		!validRegistrationIntent(stored.Intent) || !matchesRegistrationSecret(stored.ProspectiveSecret, material) {
		clear(blob)
		return nil, Registration{}, errCorruptStore
	}
	return body, Registration{
		Name: stored.Name, Platform: stored.Platform, Tags: stored.Tags, Fingerprint: stored.Fingerprint, Intent: stored.Intent,
	}, nil
}

func (s *Store) markSealed(ctx context.Context, row *ent.IdentityRecord, body []byte, workspaceID, evidence string) (*ent.IdentityRecord, error) {
	if err := utils.SyncDirectory(s.files.Name()); err != nil {
		return nil, fmt.Errorf("sync registration body: %w", err)
	}
	digest := sha256.Sum256(body)
	update := row.Update().SetState(identityrecord.StateSealed).SetBodyDigest(digest[:]).SetHostEvidence(evidence)
	if workspaceID != "" {
		update.SetWorkspaceID(workspaceID)
	}
	result, err := update.Save(ctx)
	if err != nil {
		return nil, fmt.Errorf("commit registration body: %w", err)
	}
	return result, nil
}

func (s *Store) recover(ctx context.Context) error {
	rows, err := s.client.IdentityRecord.Query().All(ctx)
	if err == nil {
		_, err = s.client.IdentityBinding.Query().All(ctx)
	}
	if err != nil {
		err = fmt.Errorf("read identity journal: %w", err)
		if used, usedErr := s.used(ctx); used || usedErr != nil {
			return errors.Join(err, usedErr)
		}
		log.Error().Err(err).Msg("The identity tables are broken. No server is bound to this installation, so it runs without them.")
		s.unusable = true
		return nil
	}
	expected := make(map[string]bool, len(rows)*4)
	for _, row := range rows {
		if !validID(row.ID) || !validScope(row.Scope, row.ID) {
			return errCorruptStore
		}
		switch row.State {
		case identityrecord.StateReserved, identityrecord.StatePrepared, identityrecord.StateSealed:
		default:
			return errCorruptStore
		}
		if isRegistrationScope(row.Scope) && row.Scope != registrationScope && row.State != identityrecord.StateSealed {
			return errCorruptStore
		}
		expected[row.ID+".material"] = true
		expected[row.ID+".material.tmp"] = true
		if isRegistrationScope(row.Scope) {
			expected[row.ID+".body"] = true
			expected[row.ID+".body.tmp"] = true
		}
	}
	dir, err := s.files.Open(".")
	if err != nil {
		return fmt.Errorf("read protected directory: %w", err)
	}
	entries, err := dir.ReadDir(-1)
	if err := errors.Join(err, dir.Close()); err != nil {
		return fmt.Errorf("read protected directory: %w", err)
	}
	for _, entry := range entries {
		if !expected[entry.Name()] || !entry.Type().IsRegular() {
			return errCorruptStore
		}
		if strings.HasSuffix(entry.Name(), ".tmp") {
			if err := s.files.Remove(entry.Name()); err != nil {
				return fmt.Errorf("clear interrupted identity write: %w", err)
			}
		}
	}
	for _, row := range rows {
		if err := s.recoverRecord(ctx, row); err != nil {
			return err
		}
	}
	return nil
}

// used reports whether this installation has or had an identity, when its tables
// cannot be read. A key always leaves a file.
func (s *Store) used(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return true, err
	}
	if bound, err := s.client.IdentityBinding.Query().Exist(ctx); err == nil && bound {
		return true, nil
	}
	dir, err := s.files.Open(".")
	if err != nil {
		return true, fmt.Errorf("read protected directory: %w", err)
	}
	names, err := dir.Readdirnames(1)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return len(names) > 0, errors.Join(err, dir.Close())
}

func (s *Store) recoverRecord(ctx context.Context, row *ent.IdentityRecord) error {
	material, err := s.readMaterial(row)
	if err != nil {
		return err
	}
	defer clear(material)
	if !isRegistrationScope(row.Scope) {
		if row.State == identityrecord.StateSealed {
			return errCorruptStore
		}
		return nil
	}
	body, _, err := s.readBody(row, material)
	if err != nil {
		return err
	}
	defer clear(body)
	if row.State == identityrecord.StatePrepared && body != nil {
		// Without its workspace the attempt was never sent, so it is not pending.
		_, err = s.markSealed(ctx, row, body, "", "")
	}
	return err
}

func registrationBytes(id string, input Registration, material []byte) ([]byte, error) {
	if input.Name == "" || input.Platform == "" || !validRegistrationIntent(input.Intent) {
		return nil, errors.New("invalid registration fields")
	}
	if _, err := input.Fingerprint.transcriptFields(); err != nil {
		return nil, err
	}
	tags := input.Tags
	if tags == nil {
		tags = map[string]string{}
	}
	secret := quotedRegistrationSecret(material)
	defer clear(secret)
	body, err := json.Marshal(registrationBody{
		Name: input.Name, Platform: input.Platform, Tags: tags, Fingerprint: input.Fingerprint,
		Attempt: id, ProspectiveSecret: secret, Intent: input.Intent,
	})
	if err != nil {
		return nil, err
	}
	if len(body) > maxRegistrationBody {
		clear(body)
		return nil, errors.New("registration body too large")
	}
	return body, nil
}

func validRegistrationIntent(intent string) bool {
	return intent == "" || intent == "new_from_image" || intent == "renew"
}

func (s *Store) attemptFrom(id string, material []byte, sealed bool) Attempt {
	secret := base64.RawURLEncoding.AppendEncode(nil, material[ed25519.SeedSize:])
	defer clear(secret)
	return Attempt{ID: id, Key: s.keyFromSeed(id, material[:ed25519.SeedSize]),
		ClientNonce: secretCommitment(secret), Sealed: sealed}
}

func (s *Store) keyFromSeed(id string, seed []byte) Key {
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	public := private.Public().(ed25519.PublicKey)
	return Key{PublicKey: base64.RawURLEncoding.EncodeToString(public), store: s, recordID: id}
}

func quotedRegistrationSecret(material []byte) []byte {
	secret := material[ed25519.SeedSize:]
	encoded := make([]byte, 2+base64.RawURLEncoding.EncodedLen(len(secret)))
	encoded[0], encoded[len(encoded)-1] = '"', '"'
	base64.RawURLEncoding.Encode(encoded[1:len(encoded)-1], secret)
	return encoded
}

func matchesRegistrationSecret(stored, material []byte) bool {
	expected := quotedRegistrationSecret(material)
	defer clear(expected)
	if bytes.Equal(stored, expected) {
		return true
	}
	// Preserve JSON string equality for escaped spellings of the same secret.
	var decoded string
	return bytes.ContainsRune(stored, '\\') && json.Unmarshal(stored, &decoded) == nil &&
		decoded == string(expected[1:len(expected)-1])
}

func secretCommitment(secret []byte) string {
	digest := sha256.Sum256(secret)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func materialSize(scope string) int {
	if isRegistrationScope(scope) {
		return ed25519.SeedSize + 32
	}
	return 32
}

func isRegistrationScope(scope string) bool {
	return scope == registrationScope || strings.HasPrefix(scope, registrationScope+"/")
}

func validScope(scope, recordID string) bool {
	if scope == registrationScope || scope == installationScope {
		return true
	}
	kind, id, found := strings.Cut(scope, "/")
	if kind == registrationScope {
		return id == recordID
	}
	return found && (kind == "incumbent" || kind == "candidate" || kind == "handoff") && validID(id)
}

func validID(value string) bool {
	_, err := wireUUID(value)
	return err == nil
}
