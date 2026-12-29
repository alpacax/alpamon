// Command pkgsign signs package repository metadata and release checksums with
// an RSA key held in AWS KMS, and exports that key as an OpenPGP public key.
//
// The KMS key comes from PACKAGE_SIGNING_KEY_ID. Region and credentials come
// from the AWS SDK's own variables. No command reads a private key.
package main

import (
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/alpacax/alpamon/v2/internal/pkgsign"
	"github.com/alpacax/alpamon/v2/tools/pkgsign/kmssigner"
)

type keyOutputs struct{ armored, binary string }

func (o *keyOutputs) addFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.armored, "out-armored", "", "armored key file to write (.asc)")
	cmd.Flags().StringVar(&o.binary, "out-binary", "", "binary key file to write (.gpg)")
	requireFlags(cmd, "out-armored", "out-binary")
}

func (o *keyOutputs) write(w io.Writer, keys *pkgsign.KeyFile) error {
	if sameFile(o.armored, o.binary) {
		return errors.New("--out-armored and --out-binary must be different files")
	}
	armored, err := keys.Armored()
	if err != nil {
		return err
	}
	binary, err := keys.Binary()
	if err != nil {
		return err
	}
	files := []outputFile{{o.armored, armored}, {o.binary, binary}}
	if err := writeFiles(files...); err != nil {
		return err
	}
	for _, fpr := range keys.Fingerprints() {
		if _, err := fmt.Fprintf(w, "fingerprint %s\n", fpr); err != nil {
			return err
		}
	}
	for _, f := range files {
		if _, err := fmt.Fprintf(w, "sha256 %x %s\n", sha256.Sum256(f.data), f.path); err != nil {
			return err
		}
	}
	return nil
}

type outputFile struct {
	path string
	data []byte
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := newCommand().ExecuteContext(ctx)
	stop()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "pkgsign:", err)
		os.Exit(1)
	}
}

func newCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "pkgsign",
		Short: "Sign package metadata with a KMS-held key",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return errors.New("a subcommand is required, see --help")
		},
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(
		newExportKeyCommand(),
		newBundleCommand(),
		newSignCommand("clearsign", "Write a cleartext-signed copy of a file (apt InRelease)", (*pkgsign.Signer).ClearSign),
		newSignCommand("detach-sign", "Write an armored detached signature (Release.gpg, repomd.xml.asc, checksums .sig)", (*pkgsign.Signer).DetachSign),
	)
	return root
}

func newExportKeyCommand() *cobra.Command {
	var created, userID, hash string
	var out keyOutputs
	cmd := &cobra.Command{
		Use:   "export-key",
		Short: "Export the KMS key as an OpenPGP public key (one KMS Sign call)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			at, err := time.Parse(time.RFC3339, created)
			if err != nil {
				return errors.New("--created must be an RFC 3339 time, such as 2026-01-02T03:04:05Z")
			}
			h, err := parseHash(hash)
			if err != nil {
				return err
			}
			signer, err := kmssigner.FromEnv(cmd.Context())
			if err != nil {
				return err
			}
			key, err := pkgsign.ExportKey(signer, pkgsign.KeyOptions{Created: at, UserID: userID, Hash: h})
			if err != nil {
				return err
			}
			return out.write(cmd.OutOrStdout(), key)
		},
	}
	cmd.Flags().StringVar(&created, "created", "", "key creation time, RFC 3339; it decides the fingerprint, so never change it for a published key")
	cmd.Flags().StringVar(&userID, "user-id", "", `user ID, "Name <email>"`)
	addHashFlag(cmd, &hash)
	out.addFlags(cmd)
	requireFlags(cmd, "created", "user-id")
	return cmd
}

func newBundleCommand() *cobra.Command {
	var current, next string
	var out keyOutputs
	cmd := &cobra.Command{
		Use:   "bundle",
		Short: "Join the current and the next public key into one key file (no KMS call)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := refuseInputs([]string{current, next}, out.armored, out.binary); err != nil {
				return err
			}
			a, err := readKeyFile(current)
			if err != nil {
				return err
			}
			b, err := readKeyFile(next)
			if err != nil {
				return err
			}
			keys, err := pkgsign.Bundle(a, b)
			if err != nil {
				return err
			}
			return out.write(cmd.OutOrStdout(), keys)
		},
	}
	cmd.Flags().StringVar(&current, "current", "", "exported public key that signs now")
	cmd.Flags().StringVar(&next, "next", "", "exported public key that signs after a switch")
	out.addFlags(cmd)
	requireFlags(cmd, "current", "next")
	return cmd
}

func newSignCommand(use, short string, sign func(*pkgsign.Signer, []byte) ([]byte, error)) *cobra.Command {
	var keys, in, out, hash string
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := parseHash(hash)
			if err != nil {
				return err
			}
			if err := refuseInputs([]string{keys, in}, out); err != nil {
				return err
			}
			keyFile, err := readKeyFile(keys)
			if err != nil {
				return err
			}
			message, err := os.ReadFile(in)
			if err != nil {
				return err
			}
			kms, err := kmssigner.FromEnv(cmd.Context())
			if err != nil {
				return err
			}
			signer, err := pkgsign.NewSigner(kms, keyFile, h)
			if err != nil {
				return err
			}
			signed, err := sign(signer, message)
			if err != nil {
				return err
			}
			if err := writeFiles(outputFile{out, signed}); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "signed by %s: %s\n", signer.Fingerprint(), out)
			return err
		},
	}
	cmd.Flags().StringVar(&keys, "keys", "", "public key file clients trust; the KMS key must be in it")
	cmd.Flags().StringVar(&in, "in", "", "file to sign")
	cmd.Flags().StringVar(&out, "out", "", "file to write")
	addHashFlag(cmd, &hash)
	requireFlags(cmd, "keys", "in", "out")
	return cmd
}

func addHashFlag(cmd *cobra.Command, hash *string) {
	cmd.Flags().StringVar(hash, "hash", "sha256", "signature hash: sha256 or sha512")
}

func requireFlags(cmd *cobra.Command, names ...string) {
	for _, name := range names {
		if err := cmd.MarkFlagRequired(name); err != nil {
			panic(err) // the flag is not defined
		}
	}
}

func parseHash(name string) (crypto.Hash, error) {
	switch name {
	case "sha256":
		return crypto.SHA256, nil
	case "sha512":
		return crypto.SHA512, nil
	}
	return 0, errors.New("--hash must be sha256 or sha512")
}

func readKeyFile(path string) (*pkgsign.KeyFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	keys, err := pkgsign.ParseKeyFile(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return keys, nil
}

// sameFile reports whether writing a and b could replace one file. Only the
// directories are resolved: the rename replaces a symlink at the last element.
// Names that differ only by case count as one, as Windows and macOS treat them.
func sameFile(a, b string) bool {
	if !strings.EqualFold(filepath.Base(a), filepath.Base(b)) {
		return false
	}
	dirA, errA := os.Stat(filepath.Dir(a))
	dirB, errB := os.Stat(filepath.Dir(b))
	return errA == nil && errB == nil && os.SameFile(dirA, dirB)
}

// refuseInputs fails if an output is one of the input files. Replacing an input
// loses it, and a rerun would then read the output instead.
func refuseInputs(inputs []string, outputs ...string) error {
	for _, out := range outputs {
		outInfo, err := os.Stat(out)
		if err != nil {
			continue // no file to lose; an unusable path fails when it is written
		}
		for _, in := range inputs {
			if inInfo, err := os.Stat(in); err == nil && os.SameFile(inInfo, outInfo) {
				return fmt.Errorf("output %s is also an input file", out)
			}
		}
	}
	return nil
}

// writeFiles writes every file under a temporary name before it renames any of
// them, so a failed write replaces none and leaves no partial file.
func writeFiles(files ...outputFile) error {
	temps := make([]string, 0, len(files))
	defer func() {
		for _, name := range temps {
			_ = os.Remove(name) // already gone if it was renamed
		}
	}()
	for _, f := range files {
		name, err := writeTemp(f)
		if err != nil {
			return err
		}
		temps = append(temps, name)
	}
	for i, f := range files {
		if err := os.Rename(temps[i], f.path); err != nil {
			return err
		}
	}
	return nil
}

// writeTemp writes f's data beside its path and returns the temporary name.
func writeTemp(f outputFile) (name string, err error) {
	// Only the rename would fail for these, after an earlier file was replaced.
	if info, err := os.Stat(f.path); f.path == "" || err == nil && info.IsDir() {
		return "", fmt.Errorf("%q is not a file path", f.path)
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.path), ".pkgsign-*")
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(f.data); err != nil {
		return "", err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return tmp.Name(), nil
}
