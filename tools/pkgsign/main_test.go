package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/alpacax/alpamon/v2/internal/pkgsign/pkgsigntest"
	"github.com/alpacax/alpamon/v2/tools/pkgsign/kmssigner"
)

const (
	currentID = "arn:aws:kms:us-east-1:111122223333:key/secret-current"
	nextID    = "arn:aws:kms:us-east-1:111122223333:key/secret-next"
	unknownID = "arn:aws:kms:us-east-1:111122223333:key/secret-unknown"
	deniedID  = "arn:aws:kms:us-east-1:111122223333:key/secret-denied"
)

// startKMS serves the two KMS operations over HTTP with local keys, and points
// the SDK at it. The real client runs, and nothing reaches AWS.
func startKMS(t *testing.T) {
	t.Helper()
	keys := map[string]crypto.Signer{
		currentID: pkgsigntest.Current(t), nextID: pkgsigntest.Next(t), unknownID: pkgsigntest.Unknown(t),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			KeyId, MessageType, SigningAlgorithm string
			Message                              []byte
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.Header().Set("Date", "secret") // the SDK logs a date it cannot parse
		_ = json.Unmarshal(body, &in)
		key := keys[in.KeyId]
		if key == nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"__type":  "AccessDeniedException",
				"message": "User: arn:aws:sts::111122223333:assumed-role/secret-role/x is not authorized on " + in.KeyId,
			})
			return
		}
		out := map[string]any{"KeyId": in.KeyId}
		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.GetPublicKey":
			der, _ := x509.MarshalPKIXPublicKey(key.Public())
			out["PublicKey"], out["KeyUsage"], out["KeySpec"] = der, "SIGN_VERIFY", "RSA_4096"
			out["SigningAlgorithms"] = []string{"RSASSA_PKCS1_V1_5_SHA_256", "RSASSA_PKCS1_V1_5_SHA_512"}
		case "TrentService.Sign":
			hash := map[string]crypto.Hash{
				"RSASSA_PKCS1_V1_5_SHA_256": crypto.SHA256, "RSASSA_PKCS1_V1_5_SHA_512": crypto.SHA512,
			}[in.SigningAlgorithm]
			if in.MessageType != "DIGEST" || len(in.Message) != hash.Size() {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			out["Signature"], _ = key.Sign(rand.Reader, in.Message, hash)
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	none := filepath.Join(t.TempDir(), "none")
	for name, value := range map[string]string{
		"AWS_ENDPOINT_URL_KMS": srv.URL, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "false", "AWS_REGION": "us-east-1", "AWS_PROFILE": "",
		"AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test", "AWS_SESSION_TOKEN": "",
		"AWS_ROLE_ARN":    "arn:aws:iam::111122223333:role/secret-role",
		"AWS_CONFIG_FILE": none, "AWS_SHARED_CREDENTIALS_FILE": none, "AWS_EC2_METADATA_DISABLED": "true",
	} {
		t.Setenv(name, value)
	}
}

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := newCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)

	// A logger would write to the process's stderr, not to cobra's.
	stderr, err := os.CreateTemp(t.TempDir(), "stderr")
	require.NoError(t, err)
	saved := os.Stderr
	os.Stderr = stderr
	err = cmd.ExecuteContext(t.Context())
	os.Stderr = saved
	require.NoError(t, stderr.Close())
	assert.Empty(t, read(t, stderr.Name()))

	text := out.String()
	if err != nil {
		text += err.Error()
	}
	assert.NotContains(t, text, "secret")
	assert.NotContains(t, text, "111122223333")
	return text, err
}

func export(t *testing.T, dir, name, keyID string) {
	t.Helper()
	t.Setenv(kmssigner.KeyIDEnv, keyID)
	_, err := run(t, "export-key", "--created", "2026-01-02T03:04:05Z", "--user-id", pkgsigntest.UserID,
		"--out-armored", filepath.Join(dir, name+".asc"), "--out-binary", filepath.Join(dir, name+".gpg"))
	require.NoError(t, err)
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}

func TestCommands_EndToEnd(t *testing.T) {
	startKMS(t)
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	export(t, dir, "current", currentID)
	export(t, dir, "again", currentID)
	export(t, dir, "next", nextID)
	assert.Equal(t, read(t, path("current.asc")), read(t, path("again.asc")))
	assert.Equal(t, read(t, path("current.gpg")), read(t, path("again.gpg")))
	want, err := pkgsigntest.Export(t, pkgsigntest.Current(t)).Armored()
	require.NoError(t, err)
	assert.Equal(t, string(want), string(read(t, path("current.asc"))), "every option must reach the key")

	t.Setenv(kmssigner.KeyIDEnv, "") // bundle needs no KMS access
	out, err := run(t, "bundle", "--current", path("current.asc"), "--next", path("next.gpg"),
		"--out-armored", path("keys.asc"), "--out-binary", path("keys.gpg"))
	require.NoError(t, err)
	fingerprints := pkgsigntest.Bundle(t).Fingerprints()
	assert.Equal(t, fmt.Sprintf("fingerprint %s\nfingerprint %s\nsha256 %x %s\nsha256 %x %s\n", fingerprints[0], fingerprints[1],
		sha256.Sum256(read(t, path("keys.asc"))), path("keys.asc"), sha256.Sum256(read(t, path("keys.gpg"))), path("keys.gpg")), out)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path("keys.gpg"))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), info.Mode().Perm(), "apt reads the key as an unprivileged user")
	}

	message := []byte("Origin: test\n")
	require.NoError(t, os.WriteFile(path("Release"), message, 0o600))
	for i, id := range []string{currentID, nextID} {
		t.Setenv(kmssigner.KeyIDEnv, id)
		out, err = run(t, "clearsign", "--keys", path("keys.asc"), "--in", path("Release"), "--out", path("InRelease"))
		require.NoError(t, err)
		assert.Contains(t, out, "signed by "+fingerprints[i])
		_, err = run(t, "detach-sign", "--hash", "sha512", "--keys", path("keys.gpg"), "--in", path("Release"), "--out", path("Release.gpg"))
		require.NoError(t, err)
		block, err := armor.Decode(bytes.NewReader(read(t, path("Release.gpg"))))
		require.NoError(t, err)
		p, err := packet.Read(block.Body)
		require.NoError(t, err)
		require.IsType(t, &packet.Signature{}, p)
		assert.Equal(t, crypto.SHA512, p.(*packet.Signature).Hash)
		t.Run("gpgv", func(t *testing.T) {
			out, err := pkgsigntest.GPGV(t, read(t, path("keys.gpg")), read(t, path("InRelease")))
			require.NoError(t, err, out)
			out, err = pkgsigntest.GPGV(t, read(t, path("keys.gpg")), read(t, path("Release.gpg")), message)
			require.NoError(t, err, out)
		})
	}
	leftovers, err := filepath.Glob(path(".pkgsign-*"))
	require.NoError(t, err)
	assert.Empty(t, leftovers)
}

func TestBundleCommand_FailsWithoutWriting(t *testing.T) {
	startKMS(t)
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	export(t, dir, "current", currentID)
	export(t, dir, "next", nextID)
	t.Chdir(dir)
	require.NoError(t, os.Mkdir(path("directory"), 0o755))
	for name, tc := range map[string]struct{ binary, want string }{
		"second file cannot be written": {path("missing/keys.gpg"), "missing"},
		"second file is a directory":    {path("directory"), "is not a file path"},
		"second file has no name":       {"", "is not a file path"},
		"one file by two names":         {"keys.asc", "must be different files"},
		"names differ only by case":     {path("KEYS.ASC"), "must be different files"},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(path("keys.asc"), []byte("old"), 0o600))
			text, err := run(t, "bundle", "--current", path("current.asc"), "--next", path("next.asc"),
				"--out-armored", path("keys.asc"), "--out-binary", tc.binary)
			require.Error(t, err)
			assert.Contains(t, text, tc.want)
			assert.Equal(t, "old", string(read(t, path("keys.asc"))))
			leftovers, err := filepath.Glob(path(".pkgsign-*"))
			require.NoError(t, err)
			assert.Empty(t, leftovers)
		})
	}
}

func TestCommands_RefuseToOverwriteInputs(t *testing.T) {
	startKMS(t)
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	export(t, dir, "current", currentID)
	export(t, dir, "next", nextID)
	t.Setenv(kmssigner.KeyIDEnv, currentID)
	require.NoError(t, os.WriteFile(path("Release"), []byte("Origin: test\n"), 0o600))
	inputs := []string{"current.asc", "next.asc", "Release"}
	before := map[string][]byte{}
	for _, name := range inputs {
		before[name] = read(t, path(name))
	}
	t.Chdir(dir)

	bundle := []string{"bundle", "--current", path("current.asc"), "--next", path("next.asc")}
	tests := map[string][]string{
		"bundle over the current key": append(bundle[:5:5], "--out-armored", "current.asc", "--out-binary", path("keys.gpg")),
		"bundle over the next key":    append(bundle[:5:5], "--out-armored", path("keys.asc"), "--out-binary", "next.asc"),
	}
	for _, use := range []string{"clearsign", "detach-sign"} {
		tests[use+" over the input"] = []string{use, "--keys", path("current.asc"), "--in", path("Release"), "--out", "Release"}
		tests[use+" over the key file"] = []string{use, "--keys", path("current.asc"), "--in", path("Release"), "--out", "current.asc"}
	}
	if runtime.GOOS != "windows" { // creating a symlink there needs a privilege
		require.NoError(t, os.Symlink(path("Release"), path("link")))
		tests["input read through a symlink"] = []string{"detach-sign", "--keys", path("current.asc"), "--in", path("link"), "--out", path("Release")}
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := run(t, args...)
			assert.ErrorContains(t, err, "is also an input file")
			for _, name := range inputs {
				assert.Equal(t, before[name], read(t, path(name)), name)
			}
		})
	}
}

// A release script that runs pkgsign with an empty variable must fail.
func TestCommands_RefuseNoSubcommand(t *testing.T) {
	_, err := run(t)
	assert.ErrorContains(t, err, "a subcommand is required")
	_, err = run(t, "")
	assert.ErrorContains(t, err, "unknown command")
	_, err = run(t, "sign")
	assert.ErrorContains(t, err, "unknown command")
}

func TestCommands_RefuseBadValues(t *testing.T) {
	_, err := run(t, "clearsign", "--hash", "md5", "--keys", "k", "--in", "i", "--out", "o")
	assert.ErrorContains(t, err, "--hash must be")
	_, err = run(t, "export-key", "--created", "today", "--user-id", pkgsigntest.UserID, "--out-armored", "a", "--out-binary", "b")
	assert.ErrorContains(t, err, "--created must be")
}

func TestSignCommand_FailsWithoutWriting(t *testing.T) {
	startKMS(t)
	dir := t.TempDir()
	export(t, dir, "current", currentID)
	in, out := filepath.Join(dir, "Release"), filepath.Join(dir, "InRelease")
	require.NoError(t, os.WriteFile(in, []byte("Origin: test\n"), 0o600))
	for name, tc := range map[string]struct{ id, region, want string }{
		"key outside the file": {unknownID, "us-east-1", "not in the key file"},
		"denied":               {deniedID, "us-east-1", "KMS GetPublicKey failed: AccessDeniedException"},
		"no key ID":            {"", "us-east-1", kmssigner.KeyIDEnv + " is not set"},
		"blank key ID":         {" \n", "us-east-1", kmssigner.KeyIDEnv + " is not set"},
		"no region":            {currentID, "", "AWS_REGION is not set"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(kmssigner.KeyIDEnv, tc.id)
			t.Setenv("AWS_REGION", tc.region)
			t.Setenv("AWS_DEFAULT_REGION", "")
			text, err := run(t, "clearsign", "--keys", filepath.Join(dir, "current.asc"), "--in", in, "--out", out)
			require.Error(t, err)
			assert.Contains(t, text, tc.want)
			_, err = os.Stat(out)
			assert.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}
