// Package pkgsign builds OpenPGP public keys and signatures around a
// crypto.Signer, so the RSA private key can stay in a service that only signs
// digests. It must not import that service's SDK: pkg/updater's tests use it.
package pkgsign

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	_ "crypto/sha256" // the digests checkHash accepts
	_ "crypto/sha512"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// maxClearLine stays below the line length, about 20,000 bytes, at which gpgv
// reports a cleartext signature as bad.
const maxClearLine = 19000

// Signer signs with one key of a key file.
type Signer struct {
	key     *openpgp.Entity
	trusted openpgp.EntityList
	signer  crypto.Signer
	pub     *rsa.PublicKey
	hash    crypto.Hash
}

// NewSigner picks the key in keys that belongs to signer. The key's creation
// time comes from the file, so a signature always names the published key.
func NewSigner(signer crypto.Signer, keys *KeyFile, hash crypto.Hash) (*Signer, error) {
	if err := checkHash(hash); err != nil {
		return nil, err
	}
	pub, ok := signer.Public().(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("signing key is %T, not RSA", signer.Public())
	}
	for _, e := range keys.entities {
		if pub.Equal(e.PrimaryKey.PublicKey) {
			return &Signer{
				key: e, trusted: openpgp.EntityList{e}, signer: signer, pub: pub, hash: hash,
			}, nil
		}
	}
	return nil, errors.New("the signing key is not in the key file")
}

// Fingerprint names the key that signs.
func (s *Signer) Fingerprint() string {
	return (&KeyFile{entities: s.trusted}).Fingerprints()[0]
}

// DetachSign returns an armored detached signature over the exact bytes of
// message.
func (s *Signer) DetachSign(message []byte) ([]byte, error) {
	if len(message) == 0 {
		return nil, errors.New("refusing to sign an empty file")
	}
	checked, entity, config := s.begin()
	var raw bytes.Buffer
	err := openpgp.DetachSign(&raw, entity, bytes.NewReader(message), config)
	if err := checked.result(err); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	_, err = openpgp.CheckDetachedSignatureAndHash(
		s.trusted, bytes.NewReader(message), bytes.NewReader(raw.Bytes()), []crypto.Hash{s.hash}, config)
	if err != nil {
		return nil, fmt.Errorf("new signature did not verify: %w", err)
	}
	return armored(openpgp.SignatureType, raw.Bytes())
}

// ClearSign returns message as a cleartext-signed document. As the format
// requires, whitespace at the end of a line is not signed and is dropped.
func (s *Signer) ClearSign(message []byte) ([]byte, error) {
	// The format puts its own line break before the signature. Leaving the last
	// one in would add an empty line to the document.
	message = bytes.TrimSuffix(message, []byte("\n"))
	if len(message) == 0 {
		return nil, errors.New("refusing to sign an empty file")
	}
	// go-crypto accepts both of these, so the check below would not catch them.
	if bytes.IndexByte(message, 0) >= 0 {
		return nil, errors.New("gpgv cannot verify cleartext that holds a NUL byte")
	}
	for i, line := range bytes.Split(message, []byte("\n")) {
		if len(line) > maxClearLine {
			return nil, fmt.Errorf("line %d is longer than the %d bytes gpgv can verify in cleartext", i+1, maxClearLine)
		}
	}
	checked, entity, config := s.begin()
	var doc bytes.Buffer
	w, err := clearsign.Encode(&doc, entity.PrivateKey, config)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if _, err := w.Write(message); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if err := checked.result(w.Close()); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}

	// clearsign writes the signature armor without the CRC line, and gpgv 2.2
	// then does not find the end of the signature. Armor it again.
	block, rest := clearsign.Decode(doc.Bytes())
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("new cleartext signature cannot be read back")
	}
	raw, err := io.ReadAll(block.ArmoredSignature.Body)
	if err != nil {
		return nil, fmt.Errorf("read new signature: %w", err)
	}
	sig, err := armored(openpgp.SignatureType, raw)
	if err != nil {
		return nil, err
	}
	// A line of the message cannot match: its leading hyphen is escaped.
	i := bytes.LastIndex(doc.Bytes(), []byte("\n-----BEGIN "+openpgp.SignatureType+"-----"))
	out := append(bytes.Clone(doc.Bytes()[:i+1]), sig...)

	block, rest = clearsign.Decode(out)
	if block == nil || len(rest) != 0 {
		return nil, errors.New("new cleartext signature cannot be read back")
	}
	if !bytes.Equal(block.Plaintext, signedText(message)) {
		return nil, errors.New("new cleartext signature does not hold the input text")
	}
	if _, err := block.VerifySignature(s.trusted, config); err != nil {
		return nil, fmt.Errorf("new signature did not verify: %w", err)
	}
	return out, nil
}

func (s *Signer) begin() (*checkedSigner, *openpgp.Entity, *packet.Config) {
	checked := &checkedSigner{inner: s.signer, pub: s.pub}
	entity := *s.key
	entity.PrivateKey = privateKey(s.key.PrimaryKey, checked)
	return checked, &entity, signConfig(s.hash, time.Now())
}

// checkedSigner verifies each value the inner signer returns and keeps its
// error: go-crypto's Signature.Sign discards the error of an RSA signer.
type checkedSigner struct {
	inner crypto.Signer
	pub   *rsa.PublicKey
	calls int
	err   error
}

func (c *checkedSigner) Public() crypto.PublicKey { return c.pub }

func (c *checkedSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.calls++
	sig, err := c.inner.Sign(rand, digest, opts)
	if err == nil && rsa.VerifyPKCS1v15(c.pub, opts.HashFunc(), digest, sig) != nil {
		err = errors.New("the signer returned a value that does not match its public key")
	}
	if err != nil {
		c.err = err
		return nil, err
	}
	return sig, nil
}

// result returns the signer's own error ahead of the one go-crypto reported.
func (c *checkedSigner) result(err error) error {
	switch {
	case c.err != nil:
		return c.err
	case err != nil:
		return err
	case c.calls != 1:
		return fmt.Errorf("expected one signing operation, got %d", c.calls)
	}
	return nil
}

// signedText drops the whitespace at line ends that a cleartext signature
// does not cover.
func signedText(message []byte) []byte {
	lines := bytes.Split(message, []byte("\n"))
	for i := range lines {
		lines[i] = bytes.TrimRight(lines[i], " \t\r")
	}
	return bytes.Join(lines, []byte("\n"))
}

// privateKey assembles the packet by hand: packet.NewSignerPrivateKey panics
// on a signer type it does not know.
func privateKey(pub *packet.PublicKey, signer crypto.Signer) *packet.PrivateKey {
	return &packet.PrivateKey{PublicKey: *pub, PrivateKey: signer}
}

func signConfig(hash crypto.Hash, now time.Time) *packet.Config {
	salted := false // a random notation would change the exported key on every run
	return &packet.Config{
		DefaultHash:                           hash,
		Time:                                  func() time.Time { return now },
		NonDeterministicSignaturesViaNotation: &salted,
	}
}

func checkHash(hash crypto.Hash) error {
	if hash != crypto.SHA256 && hash != crypto.SHA512 {
		return fmt.Errorf("unsupported signature hash %v", hash)
	}
	return nil
}
