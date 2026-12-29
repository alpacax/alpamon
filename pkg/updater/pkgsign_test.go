package updater

import (
	"bytes"
	"crypto"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/alpacax/alpamon/v2/internal/pkgsign"
	"github.com/alpacax/alpamon/v2/internal/pkgsign/pkgsigntest"
)

// Where the first block ends depends on the length of the user ID. Reading the
// blocks through separate buffers lost the second key at some lengths.
func TestParseKeyring_ReadsBothKeysOfABundle(t *testing.T) {
	const email = " <p@example.invalid>"
	for n := len(email) + 1; n <= 100; n += 3 {
		export := func(key crypto.Signer) *pkgsign.KeyFile {
			k, err := pkgsign.ExportKey(key, pkgsign.KeyOptions{
				Created: pkgsigntest.Created, UserID: strings.Repeat("a", n-len(email)) + email, Hash: crypto.SHA256,
			})
			require.NoError(t, err)
			return k
		}
		bundle, err := pkgsign.Bundle(export(pkgsigntest.Current(t)), export(pkgsigntest.Next(t)))
		require.NoError(t, err)
		armored, err := bundle.Armored()
		require.NoError(t, err)
		keyring, err := ParseKeyring(armored)
		if assert.NoError(t, err, "user ID of %d bytes", n) {
			assert.Equal(t, 2, keyring.Len(), "user ID of %d bytes", n)
		}
	}
}

func TestParseKeyring_RefusesABlockItCannotRead(t *testing.T) {
	bundle, err := pkgsigntest.Bundle(t).Armored()
	require.NoError(t, err)
	// Without the empty line after its header, the decoder skips the block.
	i := bytes.LastIndex(bundle, []byte("-----\n\n"))
	broken := slices.Delete(bundle, i+len("-----"), i+len("-----\n"))
	_, err = ParseKeyring(broken)
	assert.ErrorContains(t, err, "2 armored blocks but 1 keys")
}

// The release signer and this verifier must agree on the key bundle and on the
// checksums signature.
func TestVerifySignedChecksums_AcceptsPkgsignOutput(t *testing.T) {
	bundle, err := pkgsigntest.Bundle(t).Armored()
	require.NoError(t, err)
	keyring, err := ParseKeyring(bundle)
	require.NoError(t, err)
	require.Equal(t, 2, keyring.Len())
	checksums := []byte("0000  alpamon-1.2.3-linux-amd64.tar.gz\n")

	sign := func(key crypto.Signer, hash crypto.Hash) []byte {
		s, err := pkgsign.NewSigner(key, pkgsigntest.Export(t, key), hash)
		require.NoError(t, err)
		sig, err := s.DetachSign(checksums)
		require.NoError(t, err)
		return sig
	}
	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA512} {
		current := sign(pkgsigntest.Current(t), hash)
		assert.NoError(t, verifySignedChecksums(keyring, checksums, current))
		assert.NoError(t, verifySignedChecksums(keyring, checksums, sign(pkgsigntest.Next(t), hash)))

		tampered := append([]byte("1"), checksums[1:]...)
		assert.Equal(t, ClassSignatureInvalid, ClassOf(verifySignedChecksums(keyring, tampered, current)))
		err := verifySignedChecksums(keyring, checksums, sign(pkgsigntest.Unknown(t), hash))
		assert.Equal(t, ClassSignatureInvalid, ClassOf(err))
	}
}
