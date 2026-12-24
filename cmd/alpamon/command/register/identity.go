package register

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"runtime"
	"time"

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
a new code replaces the one before.

When Alpacon accepts no key of this host any more, it prints a key instead.
An administrator enters it only when this host is the original server.`,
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
		if err := view.CheckHandoff(ctx, configPath, server); err != nil {
			return err
		}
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
		message := ""
		if claimed {
			message, err = publishCode(ctx, server, binding, key)
			claimed = !errors.Is(err, primary.ErrNoClaim)
			if err != nil && claimed {
				return fmt.Errorf("no code was accepted, so there is none to compare: %w\nPublic key of this host: %s", err, key.PublicKey)
			}
		}
		if !claimed {
			if binding.Recovery != nil {
				return showRecoveryKey(ctx, out, server, binding)
			}
			message = "Alpacon has no open claim of this host, so there is no code to compare."
		}
		host, address := thisHost(server.URL)
		message += fmt.Sprintf("\nThis host is %s, with the IP address %s.", host, address)
		if _, pending, err := view.Registration(ctx, server.ID); err == nil {
			message += fmt.Sprintf("\nIt has not connected yet. This host asked for the name %s, and Alpacon can have added characters to it.", pending.Name)
		}
		_, err = fmt.Fprintf(out, "%s\nPublic key of this host: %s\n", message, key.PublicKey)
		return err
	})
}

// showRecoveryKey prints the key that makes this host the server again. The reader
// may sit at a copy, so it says first which host this is.
func showRecoveryKey(ctx context.Context, out io.Writer, server *config.ServerConfig, binding identity.Binding) error {
	client, err := newHTTPClient(config.ReadSSL(configPath))
	if err != nil {
		return err
	}
	current, err := primary.New(primary.Config{
		Client: client, ServerURL: config.NormalizeServerURL(server.URL), ServerID: server.ID,
		Authorization: fmt.Sprintf(`id="%s", key="%s"`, server.ID, server.Key), Fingerprint: collectFingerprintFn,
	}).HostFingerprint(ctx, binding)
	if err != nil {
		return fmt.Errorf("it could not be checked that this host made its key, so the key is not shown; run the command again later: %w", err)
	}
	host, address := thisHost(server.URL)
	same, known := identity.SameInstallation(binding.Recovery.Host, current)
	if !known {
		return errors.New("it is not clear that this host made its key, so the key is not shown; run the command again later, " +
			"or run 'alpamon register --force' to register this host as a new server")
	}
	if !same {
		_, err = fmt.Fprintf(out, "This host is %s, with the IP address %s.\n"+
			"Alpacon accepts no key of this host, and it has no key of its own yet. The agent makes one when it connects next; run this command again in a few minutes.\n", host, address)
		return err
	}
	_, err = fmt.Fprintf(out, `This host is %s, with the IP address %s.
Alpacon accepts no key of this host, so an administrator has to say which host is the original server.
A copy can have the same name. Check in your hypervisor or inventory that this host is the original server, and go on only then.
Public key of this host: %s
Enter it in Alpacon for the original server. This host then connects again, and the other host stays without access until an administrator decides about it.
If this is not the original server, do not enter the key. Run this command on the original one.
`, host, address, binding.Recovery.PublicKey)
	return err
}

// thisHost returns the name of this host and its address towards the server.
func thisHost(serverURL string) (name, address string) {
	name, err := os.Hostname()
	if err != nil {
		name = "unknown"
	}
	address = "unknown"
	target, err := url.Parse(serverURL)
	if err != nil {
		return name, address
	}
	// Connecting a UDP socket sends nothing.
	conn, err := net.DialTimeout("udp", net.JoinHostPort(target.Hostname(), "443"), 5*time.Second)
	if err != nil {
		return name, address
	}
	defer func() { _ = conn.Close() }()
	if local, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		address = local.IP.String()
	}
	return name, address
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
	case err != nil:
		return "", err
	case claim.Code != "":
		return "Code: " + claim.Code + "\nEnter it for the pending claim in Alpacon within ten minutes. It works once, and a new code replaces it.", nil
	case claim.State == "pending":
		return "Alpacon does not accept a code for this claim. Compare the public key instead.", nil
	}
	return "An administrator already decided about the claim of this host, so there is no code to compare.", nil
}
