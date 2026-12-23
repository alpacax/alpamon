package register

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/identity/primary"
	"github.com/spf13/cobra"
)

// IdentityCmd holds the commands about the installation key of this server.
var IdentityCmd = &cobra.Command{
	Use:   "identity",
	Short: "Inspect the installation identity of this server",
}

var showCodeCmd = &cobra.Command{
	Use:   "show-code",
	Short: "Show the code that tells an administrator which host this is",
	Long: `Show the code that tells an administrator which host this is.

When a second installation uses the identity of a server, an administrator
decides about it in Alpacon. The code printed here shows that the pending
claim comes from this host. It is good for ten minutes and for one use, and
a new code replaces the one before.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error { return showCode(cmd.Context(), cmd.OutOrStdout()) },
}

// effectiveUID is replaced in tests.
var effectiveUID = os.Geteuid

func init() { IdentityCmd.AddCommand(showCodeCmd) }

func showCode(ctx context.Context, out io.Writer) error {
	if runtime.GOOS != "windows" && effectiveUID() != 0 {
		return errors.New("only root can show the code; run this command with sudo")
	}
	server, err := config.ReadServer(configPath)
	if errors.Is(err, os.ErrNotExist) {
		_, err = fmt.Fprintln(out, "This host is not registered with Alpacon, so there is nothing to compare.")
		return err
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", configPath, err)
	}
	return withView(func(view *identity.View) error {
		binding, err := view.Binding(ctx, server.ID)
		if errors.Is(err, identity.ErrNotBound) {
			_, err = fmt.Fprintln(out, "This server was registered without an installation key, so there is nothing to compare.")
			return err
		}
		if err != nil {
			return err
		}
		key, claimed := binding.Keys[0], binding.CaseID != ""
		if binding.Candidate != nil {
			key, claimed = *binding.Candidate, true
		}
		message := "Alpacon has no open claim of this host, so there is no code to compare."
		if claimed {
			if message, err = publishCode(ctx, server, binding, key); err != nil {
				return fmt.Errorf("no code was accepted, so there is none to compare: %w\nPublic key of this host: %s", err, key.PublicKey)
			}
		}
		_, err = fmt.Fprintf(out, "%s\nPublic key of this host: %s\n", message, key.PublicKey)
		return err
	})
}

func publishCode(ctx context.Context, server *config.ServerConfig, binding identity.Binding, key identity.Key) (string, error) {
	client, err := newHTTPClient(config.ReadSSL(configPath))
	if err != nil {
		return "", err
	}
	runtime := primary.New(primary.Config{
		Client: client, ServerURL: config.NormalizeServerURL(server.URL), ServerID: server.ID, Fingerprint: collectFingerprintFn,
	})
	claim, err := runtime.PublishCode(ctx, binding, key)
	switch {
	case errors.Is(err, primary.ErrNoClaim):
		return "Alpacon has no open claim of this host, so there is no code to compare.", nil
	case err != nil:
		return "", err
	case claim.Code != "":
		return "Code: " + claim.Code + "\nEnter it for the pending claim in Alpacon within ten minutes. It works once, and a new code replaces it.", nil
	case claim.State == "pending":
		return "Alpacon does not accept a code for this claim. Compare the public key instead.", nil
	}
	return "An administrator already decided about the claim of this host, so there is no code to compare.", nil
}
