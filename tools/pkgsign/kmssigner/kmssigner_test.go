package kmssigner

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/alpacax/alpamon/v2/internal/pkgsign/pkgsigntest"
)

const secretKeyID = "arn:aws:kms:us-east-1:111122223333:key/secret-key-id"

type stub struct {
	key       crypto.Signer
	keyOut    *kms.GetPublicKeyOutput
	keyErr    error
	signErr   error
	signCalls []*kms.SignInput
	ctxs      []context.Context
}

func (s *stub) GetPublicKey(ctx context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	s.ctxs = append(s.ctxs, ctx)
	if aws.ToString(in.KeyId) != secretKeyID {
		return nil, errors.New("wrong key ID")
	}
	return s.keyOut, s.keyErr
}

func (s *stub) Sign(ctx context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	s.ctxs = append(s.ctxs, ctx)
	s.signCalls = append(s.signCalls, in)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.signErr != nil {
		return nil, s.signErr
	}
	hash := crypto.SHA256
	if in.SigningAlgorithm == types.SigningAlgorithmSpecRsassaPkcs1V15Sha512 {
		hash = crypto.SHA512
	}
	sig, err := s.key.Sign(rand.Reader, in.Message, hash)
	return &kms.SignOutput{Signature: sig}, err
}

func newStub(t *testing.T, pub crypto.PublicKey, key crypto.Signer) *stub {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return &stub{key: key, keyOut: &kms.GetPublicKeyOutput{
		PublicKey: der,
		KeyUsage:  types.KeyUsageTypeSignVerify,
		SigningAlgorithms: []types.SigningAlgorithmSpec{
			types.SigningAlgorithmSpecRsassaPkcs1V15Sha256, types.SigningAlgorithmSpecRsassaPkcs1V15Sha512,
		},
	}}
}

func TestSigner_SendsOnlyTheDigest(t *testing.T) {
	key := pkgsigntest.Current(t)
	api := newStub(t, key.Public(), key)
	s, err := newSigner(t.Context(), api, secretKeyID)
	require.NoError(t, err)
	assert.True(t, key.Public().(*rsa.PublicKey).Equal(s.Public()))

	d256, d512 := sha256.Sum256([]byte("text")), sha512.Sum512([]byte("text"))
	for hash, digest := range map[crypto.Hash][]byte{crypto.SHA256: d256[:], crypto.SHA512: d512[:]} {
		api.signCalls = nil
		sig, err := s.Sign(rand.Reader, digest, hash)
		require.NoError(t, err)
		require.NoError(t, rsa.VerifyPKCS1v15(key.Public().(*rsa.PublicKey), hash, digest, sig))
		require.Len(t, api.signCalls, 1)
		assert.Equal(t, types.MessageTypeDigest, api.signCalls[0].MessageType)
		assert.Equal(t, digest, api.signCalls[0].Message)
		assert.Equal(t, secretKeyID, aws.ToString(api.signCalls[0].KeyId))
	}

	_, err = s.Sign(rand.Reader, d256[:], crypto.SHA1)
	assert.ErrorContains(t, err, "unsupported signature hash")
	_, err = s.Sign(rand.Reader, d256[:], crypto.SHA512)
	assert.ErrorContains(t, err, "digest length")
	_, err = s.Sign(rand.Reader, d256[:], &rsa.PSSOptions{Hash: crypto.SHA256})
	assert.ErrorContains(t, err, "PSS")
	s.algs = nil
	_, err = s.Sign(rand.Reader, d256[:], crypto.SHA256)
	assert.ErrorContains(t, err, "does not offer")
}

func TestSigner_BoundsEveryCall(t *testing.T) {
	key := pkgsigntest.Current(t)
	api := newStub(t, key.Public(), key)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s, err := newSigner(ctx, api, secretKeyID)
	require.NoError(t, err)
	digest := sha256.Sum256(nil)
	_, err = s.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	require.Len(t, api.ctxs, 2)
	for _, c := range api.ctxs {
		deadline, ok := c.Deadline()
		require.True(t, ok)
		assert.LessOrEqual(t, time.Until(deadline), callTimeout)
	}

	cancel()
	_, err = s.Sign(rand.Reader, digest[:], crypto.SHA256)
	assert.ErrorContains(t, err, "canceled")
}

func TestNewSigner_RefusesOtherKeys(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, err = newSigner(t.Context(), newStub(t, small.Public(), small), secretKeyID)
	assert.ErrorContains(t, err, "not an RSA 4096 key")

	api := newStub(t, pkgsigntest.Current(t).Public(), nil)
	api.keyOut.KeyUsage = types.KeyUsageTypeEncryptDecrypt
	_, err = newSigner(t.Context(), api, secretKeyID)
	assert.ErrorContains(t, err, "not a signing key")

	api.keyOut.KeyUsage = types.KeyUsageTypeSignVerify
	api.keyOut.PublicKey = []byte("junk")
	_, err = newSigner(t.Context(), api, secretKeyID)
	assert.ErrorContains(t, err, "cannot be parsed")
}

func TestErrors_HideIdentifiers(t *testing.T) {
	const detail = "User: arn:aws:sts::111122223333:assumed-role/secret-role/s is not authorized on " + secretKeyID
	key := pkgsigntest.Current(t)
	digest := sha256.Sum256(nil)
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"API error":    {&smithy.OperationError{ServiceID: "KMS", Err: &smithy.GenericAPIError{Code: "AccessDeniedException", Message: detail}}, "AccessDeniedException"},
		"odd code":     {&smithy.GenericAPIError{Code: secretKeyID, Message: detail}, "without an AWS error code"},
		"other error":  {errors.New(detail), "without an AWS error code"},
		"timeout":      {context.DeadlineExceeded, "timed out"},
		"interruption": {context.Canceled, "canceled"},
	} {
		t.Run(name, func(t *testing.T) {
			api := newStub(t, key.Public(), key)
			api.signErr = tc.err
			s, err := newSigner(t.Context(), api, secretKeyID)
			require.NoError(t, err)
			_, signErr := s.Sign(rand.Reader, digest[:], crypto.SHA256)
			api.keyErr = tc.err
			_, keyErr := newSigner(t.Context(), api, secretKeyID)
			for _, err := range []error{signErr, keyErr} {
				require.ErrorContains(t, err, tc.want)
				assert.NotContains(t, err.Error(), "secret")
				assert.NotContains(t, err.Error(), "111122223333")
				assert.NoError(t, errors.Unwrap(err), "the raw error must not be reachable")
			}
		})
	}
}
