package pkgsign_test

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/alpacax/alpamon/v2/internal/pkgsign"
	"github.com/alpacax/alpamon/v2/internal/pkgsign/pkgsigntest"
)

const release = "Origin: test\nSuite: stable\n-Dashed: yes\n-----BEGIN PGP SIGNATURE-----\nSHA256:\n 00 1 main/Packages\n"

type fakeSigner struct {
	crypto.Signer
	sign func(digest []byte) ([]byte, error)
}

func (f fakeSigner) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	return f.sign(digest)
}

func binary(t *testing.T, k *pkgsign.KeyFile) []byte {
	t.Helper()
	b, err := k.Binary()
	require.NoError(t, err)
	return b
}

func armoredKeys(t *testing.T, k *pkgsign.KeyFile) []byte {
	t.Helper()
	b, err := k.Armored()
	require.NoError(t, err)
	return b
}

func newSigner(t *testing.T, key crypto.Signer, keys *pkgsign.KeyFile, hash crypto.Hash) *pkgsign.Signer {
	t.Helper()
	s, err := pkgsign.NewSigner(key, keys, hash)
	require.NoError(t, err)
	return s
}

func TestExportKey_IsReproducible(t *testing.T) {
	a := pkgsigntest.Export(t, pkgsigntest.Current(t))
	b := pkgsigntest.Export(t, pkgsigntest.Current(t))
	assert.Equal(t, binary(t, a), binary(t, b))
	assert.Equal(t, armoredKeys(t, a), armoredKeys(t, b))
	assert.Regexp(t, `^[0-9A-F]{40}$`, a.Fingerprints()[0])

	other, err := pkgsign.ExportKey(pkgsigntest.Current(t), pkgsign.KeyOptions{
		Created: pkgsigntest.Created.Add(time.Second), UserID: pkgsigntest.UserID, Hash: crypto.SHA256,
	})
	require.NoError(t, err)
	assert.NotEqual(t, a.Fingerprints(), other.Fingerprints(), "the creation time is part of the fingerprint")
}

func TestExportKey_Contents(t *testing.T) {
	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA512} {
		k, err := pkgsign.ExportKey(pkgsigntest.Current(t), pkgsign.KeyOptions{
			Created: pkgsigntest.Created, UserID: pkgsigntest.UserID, Hash: hash,
		})
		require.NoError(t, err)
		ring, err := openpgp.ReadKeyRing(bytes.NewReader(binary(t, k)))
		require.NoError(t, err)
		require.Len(t, ring, 1)
		e := ring[0]
		assert.Equal(t, 4, e.PrimaryKey.Version)
		assert.True(t, e.PrimaryKey.CreationTime.Equal(pkgsigntest.Created))
		assert.Nil(t, e.PrivateKey)
		assert.Empty(t, e.Subkeys)
		require.Contains(t, e.Identities, pkgsigntest.UserID)
		self := e.Identities[pkgsigntest.UserID].SelfSignature
		assert.Equal(t, hash, self.Hash)
		assert.True(t, self.FlagSign)
		assert.True(t, self.FlagCertify)
		assert.True(t, self.CreationTime.Equal(pkgsigntest.Created), "the current time would change the bytes on every run")
		assert.Nil(t, self.KeyLifetimeSecs, "the key must not expire")
		assert.Empty(t, self.Notations)
		for _, p := range criticalSubpackets(t, k) {
			t.Errorf("subpacket type %d is critical, and an old yum or rpm refuses the key", p)
		}
	}
}

// criticalSubpackets returns the types of the subpackets that the
// self-signature of k's first key marks as critical.
func criticalSubpackets(t *testing.T, k *pkgsign.KeyFile) []byte {
	t.Helper()
	r := packet.NewOpaqueReader(bytes.NewReader(binary(t, k)))
	for {
		p, err := r.Next()
		require.NoError(t, err)
		if p.Tag != 2 { // signature
			continue
		}
		// Version, type, two algorithms, then the length of the hashed area.
		area := p.Contents[6 : 6+int(p.Contents[4])<<8+int(p.Contents[5])]
		subpackets, err := packet.OpaqueSubpackets(area)
		require.NoError(t, err)
		require.NotEmpty(t, subpackets)
		var critical []byte
		for _, s := range subpackets {
			if s.SubType&0x80 != 0 {
				critical = append(critical, s.SubType&0x7f)
			}
		}
		return critical
	}
}

func TestExportKey_Refuses(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ok := pkgsign.KeyOptions{Created: pkgsigntest.Created, UserID: pkgsigntest.UserID, Hash: crypto.SHA256}
	for name, tc := range map[string]struct {
		signer crypto.Signer
		edit   func(*pkgsign.KeyOptions)
		want   string
	}{
		"not RSA":         {edKey, func(*pkgsign.KeyOptions) {}, "not RSA"},
		"SHA-1":           {nil, func(o *pkgsign.KeyOptions) { o.Hash = crypto.SHA1 }, "unsupported signature hash"},
		"no time":         {nil, func(o *pkgsign.KeyOptions) { o.Created = time.Time{} }, "outside the OpenPGP range"},
		"future time":     {nil, func(o *pkgsign.KeyOptions) { o.Created = time.Now().Add(48 * time.Hour).Truncate(time.Second) }, "in the future"},
		"fractional time": {nil, func(o *pkgsign.KeyOptions) { o.Created = o.Created.Add(time.Millisecond) }, "whole second"},
		"no user ID":      {nil, func(o *pkgsign.KeyOptions) { o.UserID = "" }, "Name <email>"},
		"user ID newline": {nil, func(o *pkgsign.KeyOptions) { o.UserID = "a\nb <c@d>" }, "Name <email>"},
	} {
		t.Run(name, func(t *testing.T) {
			opts := ok
			tc.edit(&opts)
			signer := tc.signer
			if signer == nil {
				signer = pkgsigntest.Current(t)
			}
			_, err := pkgsign.ExportKey(signer, opts)
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

func TestBundle(t *testing.T) {
	current := pkgsigntest.Export(t, pkgsigntest.Current(t))
	next := pkgsigntest.Export(t, pkgsigntest.Next(t))
	bundle, err := pkgsign.Bundle(current, next)
	require.NoError(t, err)
	assert.Equal(t, append(current.Fingerprints(), next.Fingerprints()...), bundle.Fingerprints())
	assert.Equal(t, append(binary(t, current), binary(t, next)...), binary(t, bundle))
	assert.Equal(t, append(armoredKeys(t, current), armoredKeys(t, next)...), armoredKeys(t, bundle))

	for name, data := range map[string][]byte{"binary": binary(t, bundle), "armored": armoredKeys(t, bundle)} {
		got, err := pkgsign.ParseKeyFile(data)
		require.NoError(t, err, name)
		assert.Equal(t, bundle.Fingerprints(), got.Fingerprints(), name)
	}

	later, err := pkgsign.ExportKey(pkgsigntest.Current(t), pkgsign.KeyOptions{
		Created: pkgsigntest.Created.Add(time.Second), UserID: pkgsigntest.UserID, Hash: crypto.SHA256,
	})
	require.NoError(t, err)
	_, err = pkgsign.Bundle(current, later)
	assert.ErrorContains(t, err, "same RSA key twice")
	_, err = pkgsign.Bundle(bundle, next)
	assert.ErrorContains(t, err, "exactly one key")
}

func TestParseKeyFile_Refuses(t *testing.T) {
	good := pkgsigntest.Export(t, pkgsigntest.Current(t))
	var secret, small, otherHash, keyExpires, sigExpires bytes.Buffer
	require.NoError(t, localEntity(t, pkgsigntest.Next(t), nil).SerializePrivate(&secret, nil))
	smallKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	require.NoError(t, localEntity(t, smallKey, nil).Serialize(&small))
	require.NoError(t, localEntity(t, pkgsigntest.Next(t), &packet.Config{DefaultHash: crypto.SHA384}).Serialize(&otherHash))
	require.NoError(t, localEntity(t, pkgsigntest.Next(t), &packet.Config{KeyLifetimeSecs: math.MaxUint32}).Serialize(&keyExpires))
	require.NoError(t, localEntity(t, pkgsigntest.Next(t), &packet.Config{SigLifetimeSecs: math.MaxUint32}).Serialize(&sigExpires))
	ed, err := openpgp.NewEntity("ed", "", "ed@example.invalid", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	require.NoError(t, err)
	ed.Subkeys = nil
	var notRSA bytes.Buffer
	require.NoError(t, ed.Serialize(&notRSA))
	var oneBlock bytes.Buffer
	w, err := armor.Encode(&oneBlock, openpgp.PublicKeyType, nil)
	require.NoError(t, err)
	_, err = w.Write(binary(t, pkgsigntest.Bundle(t)))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	brokenSelf := bytes.Clone(binary(t, good))
	brokenSelf[len(brokenSelf)-1] ^= 1

	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"empty":                   {nil, "holds no public key"},
		"text":                    {[]byte("not a key"), "read public keys"},
		"EdDSA key":               {notRSA.Bytes(), "not an RSA v4 key"},
		"small RSA key":           {small.Bytes(), "not 4096 bits"},
		"expiring key":            {keyExpires.Bytes(), "a key that expires"},
		"expiring self-signature": {sigExpires.Bytes(), "a key that expires"},
		"SHA-384 self-signature":  {otherHash.Bytes(), "unsupported signature hash"},
		"private key":             {secret.Bytes(), "holds data besides"},
		"private after public":    {append(binary(t, good), secret.Bytes()...), "holds data besides"},
		"broken self-signature":   {brokenSelf, "read public keys"},
		"trailing text":           {append(armoredKeys(t, good), "extra"...), "not a sequence of armored public key blocks"},
		"two keys in one block":   {oneBlock.Bytes(), "more than one key"},
		"truncated":               {binary(t, good)[:200], "read public keys"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := pkgsign.ParseKeyFile(tc.data)
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

// localEntity makes a key with go-crypto alone, so it can hold what ExportKey
// never writes.
func localEntity(t *testing.T, key crypto.Signer, config *packet.Config) *openpgp.Entity {
	t.Helper()
	priv := packet.NewRSAPrivateKey(pkgsigntest.Created, key.(*rsa.PrivateKey))
	e := &openpgp.Entity{PrimaryKey: &priv.PublicKey, PrivateKey: priv, Identities: map[string]*openpgp.Identity{}}
	require.NoError(t, e.AddUserId("extra", "", "extra@example.invalid", config))
	return e
}

// A subkey is the dangerous case: a software key bound to the KMS key would be
// trusted by clients while only the primary fingerprints are shown.
func TestParseKeyFile_RefusesExtraPackets(t *testing.T) {
	config := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048}
	newKey := func() *openpgp.Entity { return localEntity(t, pkgsigntest.Current(t), config) }
	certifier := localEntity(t, pkgsigntest.Next(t), config)
	for name, add := range map[string]func(*openpgp.Entity) error{
		"signing subkey":    func(e *openpgp.Entity) error { return e.AddSigningSubkey(config) },
		"encryption subkey": func(e *openpgp.Entity) error { return e.AddEncryptionSubkey(config) },
		"second user ID":    func(e *openpgp.Entity) error { return e.AddUserId("second", "", "", config) },
		"third-party certification": func(e *openpgp.Entity) error {
			return e.SignIdentity("extra <extra@example.invalid>", certifier, config)
		},
		"revocation": func(e *openpgp.Entity) error { return e.RevokeKey(packet.KeyCompromised, "", config) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newKey()
			var raw bytes.Buffer
			require.NoError(t, e.Serialize(&raw))
			_, err := pkgsign.ParseKeyFile(raw.Bytes())
			require.NoError(t, err, "the key must be fine without the extra packet")

			require.NoError(t, add(e))
			raw.Reset()
			require.NoError(t, e.Serialize(&raw))
			_, err = pkgsign.ParseKeyFile(raw.Bytes())
			assert.ErrorContains(t, err, "one user ID and one self-signature")
		})
	}
}

func TestSign_VerifiesWithGPGV(t *testing.T) {
	keyring := binary(t, pkgsigntest.Bundle(t))
	for name, key := range map[string]crypto.Signer{"current": pkgsigntest.Current(t), "next": pkgsigntest.Next(t)} {
		for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA512} {
			t.Run(name+" "+hash.String(), func(t *testing.T) {
				s := newSigner(t, key, pkgsigntest.Bundle(t), hash)
				for _, message := range []string{release, "no final newline", "blank lines\n\n\n", strings.Repeat("x", 19000) + "\n", "trailing space \t\nnext\n"} {
					detached, err := s.DetachSign([]byte(message))
					require.NoError(t, err)
					out, err := pkgsigntest.GPGV(t, keyring, detached, []byte(message))
					require.NoError(t, err, out)
					assert.Contains(t, out, "Good signature")

					clear, err := s.ClearSign([]byte(message))
					require.NoError(t, err)
					out, err = pkgsigntest.GPGV(t, keyring, clear)
					require.NoError(t, err, out)
					assert.Contains(t, out, "Good signature")
					assert.NotContains(t, out, "WARNING")
				}
			})
		}
	}
}

func TestSign_GPGVRejects(t *testing.T) {
	keyring := binary(t, pkgsigntest.Bundle(t))
	unknown := newSigner(t, pkgsigntest.Unknown(t), pkgsigntest.Export(t, pkgsigntest.Unknown(t)), crypto.SHA256)
	detached, err := unknown.DetachSign([]byte(release))
	require.NoError(t, err)
	out, err := pkgsigntest.GPGV(t, keyring, detached, []byte(release))
	require.Error(t, err, out)
	assert.Contains(t, out, "No public key")
	clear, err := unknown.ClearSign([]byte(release))
	require.NoError(t, err)
	out, err = pkgsigntest.GPGV(t, keyring, clear)
	require.Error(t, err, out)
	assert.Contains(t, out, "No public key")

	known := newSigner(t, pkgsigntest.Current(t), pkgsigntest.Bundle(t), crypto.SHA256)
	clear, err = known.ClearSign([]byte(release))
	require.NoError(t, err)
	out, err = pkgsigntest.GPGV(t, keyring, bytes.Replace(clear, []byte("stable"), []byte("stabie"), 1))
	require.Error(t, err, out)
	assert.Contains(t, out, "BAD signature")
}

func TestDetachSign_StampsTheSigningTime(t *testing.T) {
	s := newSigner(t, pkgsigntest.Current(t), pkgsigntest.Bundle(t), crypto.SHA256)
	before := time.Now().Truncate(time.Second)
	out, err := s.DetachSign([]byte(release))
	require.NoError(t, err)
	block, err := armor.Decode(bytes.NewReader(out))
	require.NoError(t, err)
	p, err := packet.Read(block.Body)
	require.NoError(t, err)
	require.IsType(t, &packet.Signature{}, p)
	assert.WithinRange(t, p.(*packet.Signature).CreationTime, before, time.Now())
}

func TestClearSign_Format(t *testing.T) {
	s := newSigner(t, pkgsigntest.Current(t), pkgsigntest.Bundle(t), crypto.SHA256)
	out, err := s.ClearSign([]byte(release))
	require.NoError(t, err)
	assert.True(t, bytes.HasPrefix(out, []byte("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nOrigin: test\n")))
	assert.Regexp(t, `\n=[A-Za-z0-9+/]{4}\n-----END PGP SIGNATURE-----\n$`, string(out), "gpgv 2.2 needs the CRC line")
	assert.Contains(t, string(out), "main/Packages\n-----BEGIN PGP SIGNATURE-----\n", "no empty line before the signature")
	block, rest := clearsign.Decode(out)
	require.NotNil(t, block)
	assert.Empty(t, rest)
	assert.Equal(t, strings.TrimSuffix(release, "\n"), string(block.Plaintext))
}

func TestNewSigner_RefusesKeyOutsideTheFile(t *testing.T) {
	_, err := pkgsign.NewSigner(pkgsigntest.Unknown(t), pkgsigntest.Bundle(t), crypto.SHA256)
	assert.ErrorContains(t, err, "not in the key file")
	_, err = pkgsign.NewSigner(pkgsigntest.Current(t), pkgsigntest.Bundle(t), crypto.SHA1)
	assert.ErrorContains(t, err, "unsupported signature hash")
}

func TestSign_ReportsSignerFailure(t *testing.T) {
	failure := errors.New("the service said no")
	other := pkgsigntest.Next(t)
	keys := pkgsigntest.Bundle(t)
	for name, tc := range map[string]struct {
		sign func([]byte) ([]byte, error)
		want string
	}{
		"error":         {func([]byte) ([]byte, error) { return nil, failure }, failure.Error()},
		"empty value":   {func([]byte) ([]byte, error) { return nil, nil }, "does not match its public key"},
		"another key's": {func(d []byte) ([]byte, error) { return other.Sign(rand.Reader, d, crypto.SHA256) }, "does not match its public key"},
	} {
		t.Run(name, func(t *testing.T) {
			key := fakeSigner{pkgsigntest.Current(t), tc.sign}
			_, err := pkgsign.ExportKey(key, pkgsign.KeyOptions{Created: pkgsigntest.Created, UserID: pkgsigntest.UserID, Hash: crypto.SHA256})
			assert.ErrorContains(t, err, tc.want)
			s := newSigner(t, key, keys, crypto.SHA256)
			_, err = s.DetachSign([]byte(release))
			assert.ErrorContains(t, err, tc.want)
			_, err = s.ClearSign([]byte(release))
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

func TestSign_RefusesEmptyInput(t *testing.T) {
	s := newSigner(t, pkgsigntest.Current(t), pkgsigntest.Bundle(t), crypto.SHA256)
	_, err := s.DetachSign(nil)
	assert.ErrorContains(t, err, "empty")
	_, err = s.ClearSign([]byte("\n"))
	assert.ErrorContains(t, err, "empty")
}

func TestClearSign_RefusesTextGnuPGCannotVerify(t *testing.T) {
	s := newSigner(t, pkgsigntest.Current(t), pkgsigntest.Bundle(t), crypto.SHA256)
	_, err := s.ClearSign([]byte("ok\n" + strings.Repeat("x", 19001) + "\n"))
	assert.ErrorContains(t, err, "line 2 is longer")
	_, err = s.ClearSign([]byte("a\x00\nb\n"))
	assert.ErrorContains(t, err, "NUL byte")
}
