package updater

import (
	"crypto"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/alpacax/alpamon/v2/internal/pkgsign"
	"github.com/alpacax/alpamon/v2/internal/pkgsign/pkgsigntest"
)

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
