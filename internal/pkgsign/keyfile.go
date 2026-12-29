package pkgsign

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

const keyBits = 4096

// userIDRe is the "Name <email>" form. OpenPGP implementations refuse the
// parentheses and angle brackets inside either part.
var userIDRe = regexp.MustCompile(`^[^()<>\x00-\x1f\x7f]*[^()<>\x00-\x20\x7f] <[^()<>\x00-\x20\x7f]+>$`)

// KeyOptions are the values that, with the RSA key, decide the exported bytes.
type KeyOptions struct {
	// Created is hashed into the fingerprint, so a different value makes a
	// different key. It has one-second precision.
	Created time.Time
	// UserID has the form "Name <email>".
	UserID string
	Hash   crypto.Hash
}

// KeyFile is a set of OpenPGP public keys. Each key is one RSA primary key with
// one user ID and its self-signature, and nothing else.
type KeyFile struct {
	entities openpgp.EntityList
}

// ExportKey wraps signer's RSA public key as an OpenPGP v4 key. The
// self-signature makes this one signing operation. The same key and options
// always give the same bytes.
func ExportKey(signer crypto.Signer, opts KeyOptions) (*KeyFile, error) {
	pub, ok := signer.Public().(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("signing key is %T, not RSA", signer.Public())
	}
	if err := checkHash(opts.Hash); err != nil {
		return nil, err
	}
	created := opts.Created.UTC()
	switch {
	case created.Unix() <= 0 || created.Unix() > math.MaxUint32:
		return nil, errors.New("key creation time is outside the OpenPGP range")
	case created.Nanosecond() != 0:
		return nil, errors.New("key creation time must be a whole second")
	case created.After(time.Now()):
		return nil, errors.New("key creation time is in the future")
	}
	if !userIDRe.MatchString(opts.UserID) {
		return nil, errors.New(`user ID must have the form "Name <email>"`)
	}
	uid := &packet.UserId{Id: opts.UserID}

	checked := &checkedSigner{inner: signer, pub: pub}
	priv := privateKey(packet.NewRSAPublicKey(created, pub), checked)
	primary := true
	self := &packet.Signature{
		Version:           priv.Version,
		SigType:           packet.SigTypePositiveCert,
		PubKeyAlgo:        priv.PubKeyAlgo,
		Hash:              opts.Hash,
		CreationTime:      created,
		IssuerKeyId:       &priv.KeyId,
		IssuerFingerprint: priv.Fingerprint,
		IsPrimaryId:       &primary,
		FlagsValid:        true,
		FlagCertify:       true,
		FlagSign:          true,
	}
	config := signConfig(opts.Hash, created)
	// yum 3 (Amazon Linux 2) and rpm 4.14 (openSUSE Leap 15.4) refuse a key that
	// marks these two as critical.
	config.InsecureGenerateNonCriticalSignatureCreationTime = true
	config.InsecureGenerateNonCriticalKeyFlags = true
	err := self.SignUserId(uid.Id, &priv.PublicKey, priv, config)
	if err := checked.result(err); err != nil {
		return nil, fmt.Errorf("sign user ID: %w", err)
	}

	var buf bytes.Buffer
	for _, p := range []interface{ Serialize(io.Writer) error }{&priv.PublicKey, uid, self} {
		if err := p.Serialize(&buf); err != nil {
			return nil, fmt.Errorf("serialize key: %w", err)
		}
	}
	// Reading it back checks the self-signature.
	return ParseKeyFile(buf.Bytes())
}

// ParseKeyFile reads a binary key file or armored blocks of one key each. It
// refuses anything besides the packets ExportKey writes, private keys included.
func ParseKeyFile(data []byte) (*KeyFile, error) {
	raw := data
	if trimmed := bytes.TrimSpace(data); bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		var err error
		if raw, err = dearmorKeys(trimmed); err != nil {
			return nil, err
		}
	}
	entities, err := openpgp.ReadKeyRing(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("read public keys: %w", err)
	}
	if len(entities) == 0 {
		return nil, errors.New("key file holds no public key")
	}
	k := &KeyFile{entities: entities}
	seen := map[string]bool{}
	for _, e := range entities {
		pub, ok := e.PrimaryKey.PublicKey.(*rsa.PublicKey)
		if !ok || e.PrimaryKey.Version != 4 {
			return nil, errors.New("key file holds a key that is not an RSA v4 key")
		}
		if pub.N.BitLen() != keyBits {
			return nil, fmt.Errorf("key file holds an RSA key that is not %d bits", keyBits)
		}
		if !exportedShape(e) {
			return nil, errors.New("key file holds a key with more than a primary key, one user ID and one self-signature")
		}
		for _, id := range e.Identities {
			if err := checkHash(id.SelfSignature.Hash); err != nil {
				return nil, fmt.Errorf("self-signature: %w", err)
			}
			if id.SelfSignature.KeyLifetimeSecs != nil || id.SelfSignature.SigLifetimeSecs != nil {
				return nil, errors.New("key file holds a key that expires")
			}
		}
		// By modulus: one RSA key under two creation times has two fingerprints.
		if seen[pub.N.String()] {
			return nil, errors.New("key file holds the same RSA key twice")
		}
		seen[pub.N.String()] = true
	}
	// ReadKeyRing skips what it cannot use. Comparing the bytes catches that,
	// and private key packets, which are never written back.
	out, err := k.Binary()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(out, raw) {
		return nil, errors.New("key file holds data besides RSA public keys, user IDs and self-signatures")
	}
	return k, nil
}

// Bundle joins two single-key files, the current key first.
func Bundle(current, next *KeyFile) (*KeyFile, error) {
	if len(current.entities) != 1 || len(next.entities) != 1 {
		return nil, errors.New("each file to bundle must hold exactly one key")
	}
	a, err := current.Binary()
	if err != nil {
		return nil, err
	}
	b, err := next.Binary()
	if err != nil {
		return nil, err
	}
	return ParseKeyFile(append(a, b...))
}

// Fingerprints returns the keys' fingerprints in file order, in upper-case hex.
func (k *KeyFile) Fingerprints() []string {
	out := make([]string, 0, len(k.entities))
	for _, e := range k.entities {
		out = append(out, strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint)))
	}
	return out
}

// Binary returns the keys as concatenated packets, the form apt reads from a
// .gpg file.
func (k *KeyFile) Binary() ([]byte, error) {
	var buf bytes.Buffer
	for _, e := range k.entities {
		if err := e.Serialize(&buf); err != nil {
			return nil, fmt.Errorf("serialize key: %w", err)
		}
	}
	return buf.Bytes(), nil
}

// Armored returns one armored block per key. Older rpm versions import only the
// first key of a block that holds several.
func (k *KeyFile) Armored() ([]byte, error) {
	var out bytes.Buffer
	for _, e := range k.entities {
		var raw bytes.Buffer
		if err := e.Serialize(&raw); err != nil {
			return nil, fmt.Errorf("serialize key: %w", err)
		}
		block, err := armored(openpgp.PublicKeyType, raw.Bytes())
		if err != nil {
			return nil, err
		}
		out.Write(block)
	}
	return out.Bytes(), nil
}

// exportedShape reports whether e has only the packets ExportKey writes. A
// subkey matters most: clients would trust it, and Fingerprints does not list it.
func exportedShape(e *openpgp.Entity) bool {
	if len(e.Subkeys) != 0 || len(e.Revocations) != 0 || len(e.Identities) != 1 {
		return false
	}
	for _, id := range e.Identities {
		if id.SelfSignature == nil || len(id.Signatures) != 1 || len(id.Revocations) != 0 {
			return false
		}
	}
	return true
}

func dearmorKeys(data []byte) ([]byte, error) {
	var raw []byte
	for rest := data; len(rest) > 0; {
		const end = "-----END PGP PUBLIC KEY BLOCK-----"
		i := bytes.Index(rest, []byte(end))
		if i < 0 || !bytes.HasPrefix(rest, []byte("-----BEGIN "+openpgp.PublicKeyType+"-----")) {
			return nil, errors.New("key file is not a sequence of armored public key blocks")
		}
		block, err := armor.Decode(bytes.NewReader(rest[:i+len(end)]))
		if err != nil {
			return nil, fmt.Errorf("decode key block: %w", err)
		}
		body, err := io.ReadAll(block.Body)
		if err != nil {
			return nil, fmt.Errorf("decode key block: %w", err)
		}
		entities, err := openpgp.ReadKeyRing(bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("read public keys: %w", err)
		}
		// Clients on an older rpm would not trust the later keys; see Armored.
		if len(entities) > 1 {
			return nil, errors.New("an armored block holds more than one key")
		}
		raw = append(raw, body...)
		rest = bytes.TrimSpace(rest[i+len(end):])
	}
	return raw, nil
}

// armored encodes data with the CRC line, which gpgv 2.2 needs.
func armored(blockType string, data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := armor.EncodeWithChecksumOption(&buf, blockType, nil, true)
	if err != nil {
		return nil, fmt.Errorf("armor: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return nil, fmt.Errorf("armor: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("armor: %w", err)
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}
