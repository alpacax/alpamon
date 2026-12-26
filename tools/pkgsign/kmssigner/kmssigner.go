// Package kmssigner is a crypto.Signer for an RSA key held in AWS KMS. It sends
// KMS only digests, and it never sees the private key.
package kmssigner

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/logging"
)

// KeyIDEnv names the variable that holds the KMS key ID, ARN or alias. The role
// and the region come from the SDK's own variables, such as AWS_ROLE_ARN with
// AWS_WEB_IDENTITY_TOKEN_FILE, and AWS_REGION.
const KeyIDEnv = "PACKAGE_SIGNING_KEY_ID"

// callTimeout bounds one KMS call, its retries and any credential exchange.
const callTimeout = 30 * time.Second

const keyBits = 4096

var errorCodeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z.]{0,63}$`)

// kmsAPI is the part of the KMS client this package calls.
type kmsAPI interface {
	GetPublicKey(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Sign(context.Context, *kms.SignInput, ...func(*kms.Options)) (*kms.SignOutput, error)
}

// Signer signs digests with RSASSA-PKCS1-v1_5.
type Signer struct {
	ctx   context.Context // crypto.Signer has no parameter for it
	api   kmsAPI
	keyID string
	pub   *rsa.PublicKey
	algs  []types.SigningAlgorithmSpec
}

// FromEnv connects to the key that the environment names.
func FromEnv(ctx context.Context) (*Signer, error) {
	keyID := strings.TrimSpace(os.Getenv(KeyIDEnv))
	if keyID == "" {
		return nil, fmt.Errorf("%s is not set", KeyIDEnv)
	}
	// The SDK's log lines can name the key and the role, so it gets no logger.
	cfg, err := config.LoadDefaultConfig(ctx, config.WithLogger(logging.Nop{}))
	if err != nil {
		return nil, redact("load the AWS configuration", err)
	}
	if cfg.Region == "" {
		return nil, errors.New("AWS_REGION is not set")
	}
	return newSigner(ctx, kms.NewFromConfig(cfg), keyID)
}

// newSigner reads the public key and refuses a key that is not an RSA 4096 signing
// key. ctx also bounds the later Sign calls.
func newSigner(ctx context.Context, api kmsAPI, keyID string) (*Signer, error) {
	callCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	out, err := api.GetPublicKey(callCtx, &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		return nil, redact("KMS GetPublicKey", err)
	}
	if out.KeyUsage != types.KeyUsageTypeSignVerify {
		return nil, errors.New("the KMS key is not a signing key")
	}
	parsed, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, errors.New("KMS returned a public key that cannot be parsed")
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() != keyBits {
		return nil, fmt.Errorf("the KMS key is not an RSA %d key", keyBits)
	}
	return &Signer{ctx: ctx, api: api, keyID: keyID, pub: pub, algs: out.SigningAlgorithms}, nil
}

// Public returns the *rsa.PublicKey that KMS reported.
func (s *Signer) Public() crypto.PublicKey { return s.pub }

// Sign asks KMS to sign digest, a SHA-256 or SHA-512 value.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, pss := opts.(*rsa.PSSOptions); pss {
		return nil, errors.New("RSA-PSS is not supported")
	}
	var alg types.SigningAlgorithmSpec
	switch opts.HashFunc() {
	case crypto.SHA256:
		alg = types.SigningAlgorithmSpecRsassaPkcs1V15Sha256
	case crypto.SHA512:
		alg = types.SigningAlgorithmSpecRsassaPkcs1V15Sha512
	default:
		return nil, fmt.Errorf("unsupported signature hash %v", opts.HashFunc())
	}
	if len(digest) != opts.HashFunc().Size() {
		return nil, errors.New("the digest length does not match its hash")
	}
	if !slices.Contains(s.algs, alg) {
		return nil, fmt.Errorf("the KMS key does not offer %s", alg)
	}
	ctx, cancel := context.WithTimeout(s.ctx, callTimeout)
	defer cancel()
	out, err := s.api.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(s.keyID),
		Message:          digest,
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: alg,
	})
	if err != nil {
		return nil, redact("KMS Sign", err)
	}
	return out.Signature, nil
}

// redact keeps the operation and the AWS error code. The message and the
// wrapped error are dropped: they carry key and role ARNs and account IDs.
func redact(op string, err error) error {
	var api smithy.APIError
	switch {
	case errors.As(err, &api) && errorCodeRe.MatchString(api.ErrorCode()):
		return fmt.Errorf("%s failed: %s", op, api.ErrorCode())
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%s failed: timed out", op)
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("%s failed: canceled", op)
	}
	return fmt.Errorf("%s failed without an AWS error code: check the credentials, the region and the network", op)
}
