package register

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/db"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/identity/primary"
	"github.com/alpacax/alpamon/v2/pkg/migrate"
	"github.com/alpacax/alpamon/v2/pkg/runner"
	"github.com/rs/zerolog/log"
)

// lockWait bounds the wait for a stopping agent to let go of its database.
const lockWait = 10 * time.Second

var (
	identityPathFn       = db.Path
	collectFingerprintFn = identity.CollectFingerprint
)

// protectedRegistration is a registration with an installation key. Until the
// server admits the agent, the store holds it as pending, and the same command
// finishes it after a failure at any point.
type protectedRegistration struct {
	registrar *primary.Registrar
	workspace *primary.Workspace
	store     *identity.Store
	stopped   bool            // the running agent was stopped for this
	failed    *uncheckedError // of the registration in the configuration
}

// findProtection asks whether the workspace registers servers with an installation
// key. It returns nil when it does not, for a registration as it always was. Without
// answered it is not clear that Alpacon said so.
func findProtection(ctx context.Context) (protected *protectedRegistration, answered bool, err error) {
	client, err := createHTTPClient()
	if err != nil {
		return nil, false, err
	}
	registrar := &primary.Registrar{
		Client: client, ServerURL: config.NormalizeServerURL(serverURL), Authorization: fmt.Sprintf(`token="%s"`, apiToken),
	}
	workspace, answered, err := registrar.Workspace(ctx)
	if err != nil {
		return nil, false, explain(err)
	}
	if workspace == nil {
		return nil, answered, nil
	}
	if runtime.GOOS == "windows" {
		return nil, true, errors.New("this workspace registers servers with an installation key, which this version of Alpamon does not support on Windows yet")
	}
	if !strings.HasPrefix(strings.ToLower(registrar.ServerURL), "https://") {
		return nil, true, errUnverified("use an https:// URL")
	}
	if !sslVerify {
		return nil, true, errUnverified("run the command again without --ssl-verify=false, and pass --ca-cert when the certificate comes from a private authority")
	}
	return &protectedRegistration{registrar: registrar, workspace: workspace}, true, nil
}

func errUnverified(next string) error {
	return fmt.Errorf("this workspace registers servers with an installation key, and that needs a verified TLS connection, "+
		"because the agent acts on what the server says about its protection; %s", next)
}

// checkUnprotected refuses to replace a protected server with one that is not.
func checkUnprotected(ctx context.Context, prior *config.ServerConfig) error {
	return withView(func(view *identity.View) error {
		unfinished, err := view.Unfinished(ctx)
		if err != nil {
			return err
		}
		if unfinished && !force {
			return errors.New("an earlier registration with an installation key is not finished, and this workspace does not offer that now; " +
				"run the same command again later, or use --force to register without a key")
		}
		if prior == nil || config.NormalizeServerURL(prior.URL) != config.NormalizeServerURL(serverURL) {
			return nil
		}
		protected, err := view.Protected(ctx, prior.ID)
		if err == nil && protected {
			err = errors.New("this server is registered with an installation key, and this workspace does not offer that now; " +
				"run the same command again later, or run 'alpamon unregister' first")
		}
		return err
	})
}

// isProtected reports whether this host holds an installation key for the server.
func isProtected(ctx context.Context, server *config.ServerConfig) (protected bool, err error) {
	if server == nil {
		return false, nil
	}
	err = withView(func(view *identity.View) error {
		protected, err = view.Protected(ctx, server.ID)
		return err
	})
	return protected, err
}

// checkHandoff fails when this host stores a credential that does not belong in
// the configuration.
func checkHandoff(ctx context.Context, server *config.ServerConfig) error {
	if server == nil {
		return nil
	}
	return withView(func(view *identity.View) error { return view.CheckHandoff(ctx, configPath, server) })
}

// neverStarted reports whether the configuration holds a protected registration
// that the server has not admitted yet.
func neverStarted(ctx context.Context) (*config.ServerConfig, bool) {
	server, err := config.ReadServer(configPath)
	if err != nil || config.NormalizeServerURL(server.URL) != config.NormalizeServerURL(serverURL) {
		return nil, false
	}
	found := false
	err = withView(func(view *identity.View) (err error) {
		found, err = view.Unconfigured(ctx, server.ID)
		return err
	})
	return server, err == nil && found
}

// uncheckedError means that Alpacon did not answer the check of an earlier
// registration.
type uncheckedError struct{ err error }

func (e *uncheckedError) Unwrap() error { return e.err }

// refused reports whether Alpacon itself refuses the server, as it does once the
// server is deleted.
func (e *uncheckedError) refused() bool { return e != nil && primary.RefusesServer(e.err) }

// causes names what a refused credential can mean. Alpacon has one answer for all.
func (e *uncheckedError) causes() string {
	if refusal, ok := errors.AsType[*runner.HandshakeError](e.err); !ok || refusal.StatusCode != http.StatusUnauthorized {
		return "If the old server is still in Alpacon, remove it there."
	}
	return "The old server was deleted, it is disabled, or it does not allow the IP address of this host. " +
		"In the last two cases it still exists in Alpacon; remove it there if it is not needed."
}

func (e *uncheckedError) Error() string {
	if e.refused() {
		return fmt.Sprintf("%s holds a registration that never connected, and Alpacon refuses its server; "+
			"use --force to register this host as a new server: %v\n%s", configPath, e.err, e.causes())
	}
	return fmt.Sprintf("%s holds a registration that never connected, and it could not be checked that this host made it; "+
		"run the same command again later, or use --force to go on without this check: %v", configPath, e.err)
}

// checkRegisteredHere returns the registration of server. It refuses one that came
// with a copied disk, since its server belongs to the host that registered it.
func checkRegisteredHere(ctx context.Context, server *config.ServerConfig) (registered identity.PendingRegistration, err error) {
	client, err := newHTTPClient(config.ReadSSL(configPath))
	if err != nil {
		return registered, err
	}
	err = withView(func(view *identity.View) error {
		var binding identity.Binding
		binding, registered, err = view.Registration(ctx, server.ID)
		if err != nil {
			return fmt.Errorf("read the earlier registration: %w", err)
		}
		current, err := primary.New(primary.Config{
			Client: client, ServerURL: config.NormalizeServerURL(server.URL), ServerID: server.ID,
			Authorization: fmt.Sprintf(`id="%s", key="%s"`, server.ID, server.Key), Fingerprint: collectFingerprintFn,
		}).HostFingerprint(ctx, binding)
		if err != nil {
			return &uncheckedError{err}
		}
		if same, known := identity.SameInstallation(registered.Fingerprint, current); !known || !same {
			return fmt.Errorf("%s holds a registration that never connected, and this host does not look like the one that made it; "+
				"use --force to register this host as a new server", configPath)
		}
		return nil
	})
	return registered, err
}

// printKept tells what the server keeps from an earlier run instead of what this
// one was asked for.
func printKept(kept identity.PendingRegistration, name string, tags map[string]string) {
	if name == kept.Name && maps.Equal(tags, kept.Tags) {
		return
	}
	list := "no tags"
	if len(kept.Tags) > 0 {
		var pairs []string
		for _, key := range slices.Sorted(maps.Keys(kept.Tags)) {
			pairs = append(pairs, key+"="+kept.Tags[key])
		}
		list = "the tags " + strings.Join(pairs, ", ")
	}
	fmt.Printf("The earlier run asked for the name %s and %s, and the server keeps what it got then. Change it in Alpacon.\n", kept.Name, list)
}

// forgetRegistration ends a registration that the server never admitted, so that
// the next one makes a new server.
func forgetRegistration(ctx context.Context, server *config.ServerConfig) {
	if server == nil {
		return
	}
	found := false
	err := withView(func(view *identity.View) (err error) {
		found, err = view.Unconfigured(ctx, server.ID)
		return err
	})
	if err != nil || !found {
		return
	}
	registration := &protectedRegistration{stopped: true}
	if err = registration.open(ctx); err == nil {
		err = registration.store.FinishRegistration(ctx, server.ID)
	}
	registration.close()
	if err != nil {
		fmt.Printf("Warning: failed to end the registration of %s: %v\n", server.ID, err)
	}
}

func withView(read func(*identity.View) error) error {
	if runtime.GOOS == "windows" {
		return read(&identity.View{})
	}
	path, err := identityPathFn()
	if err != nil {
		return err
	}
	view, err := identity.OpenView(path)
	if err != nil {
		return fmt.Errorf("read the identity of this installation: %w", err)
	}
	return errors.Join(read(view), view.Close())
}

// open takes over the database of this installation. An agent that runs with an
// earlier registration has to stop for it.
func (p *protectedRegistration) open(ctx context.Context) error {
	if err := ensureDirectoriesFn(); err != nil {
		return fmt.Errorf("failed to create directories: %w", err)
	}
	path, err := identityPathFn()
	if err != nil {
		return err
	}
	quiet := log.Logger
	log.Logger = log.Output(io.Discard)
	defer func() { log.Logger = quiet }()
	for deadline := time.Now().Add(lockWait); ; {
		p.store, err = identity.OpenAt(ctx, path)
		if !errors.Is(err, identity.ErrAlreadyRunning) {
			break
		}
		if !p.stopped {
			fmt.Println("Stopping the running alpamon service. A Websh session ends with it, and nothing is registered then: " +
				"the agent starts again as it was. Run this command over SSH or on the console instead.")
			p.stopped = true
			if err := stopServiceFn(); err != nil {
				return fmt.Errorf("stop the running agent: %w", err)
			}
			continue
		}
		if time.Now().After(deadline) {
			return errors.New("alpamon is still running on this host; stop it and run the same command again")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	if err != nil {
		return fmt.Errorf("open the identity of this installation: %w\nto register this host as a new server, move %s and the identity directory beside it away and run the same command again", err, path)
	}
	return nil
}

// close must come before the agent starts, which needs the store.
func (p *protectedRegistration) close() {
	if p.store != nil {
		_ = p.store.Close()
		p.store = nil
	}
}

// restart puts an agent back that open stopped, unless the registration is over.
func (p *protectedRegistration) restart(ctx context.Context) {
	p.close()
	if info, err := os.Stat(configPath); !p.stopped || err != nil || info.Size() == 0 {
		return
	}
	fmt.Println("Starting the alpamon service again...")
	if err := startStopped(ctx); err != nil {
		fmt.Printf("Warning: Failed to start service: %v\n", err)
		printManualStartHint()
	}
}

// startStopped starts the agent although a signal ended ctx. The signal may have
// reached the commands that start the service as well, so they get a second try.
func startStopped(ctx context.Context) error {
	err := startServiceFn()
	if err != nil && ctx.Err() != nil {
		err = startServiceFn()
	}
	return err
}

// create registers the server, or finishes the registration that an earlier run
// left. prior is the server in the configuration that this one replaces.
func (p *protectedRegistration) create(ctx context.Context, request RegisterRequest, prior *config.ServerConfig) (*RegisterResponse, error) {
	fingerprint, err := collectFingerprintFn(ctx, p.workspace.Salt, noCloudProbe)
	if err != nil {
		return nil, fmt.Errorf("identify this host: %w", err)
	}
	if fingerprint.Firmware == "" && fingerprint.Cloud == "" && fingerprint.OSInstall == "" {
		return nil, errors.New("this workspace needs a way to recognize this host, and it has no firmware ID, cloud instance ID or machine ID; " +
			"create /etc/machine-id (for example with systemd-machine-id-setup) and run the same command again")
	}
	if !fingerprint.Recognizable() {
		return nil, errors.New("this workspace needs a way to recognize this host, and its machine ID alone is not enough; " +
			"it has no firmware ID or cloud instance ID, and Alpamon can read neither its boot ID (/proc/sys/kernel/random/boot_id on Linux) " +
			"nor a globally administered network address; make one of them available and run the same command again")
	}
	pending, found, err := p.store.PendingRegistration(ctx, p.workspace.ID)
	if err != nil {
		return nil, fmt.Errorf("read the earlier registration: %w", err)
	}
	if found {
		same, known := identity.SameInstallation(pending.Fingerprint, fingerprint)
		inConfig := prior != nil && pending.ServerID == prior.ID
		if inConfig && p.failed != nil {
			if p.failed.refused() {
				fmt.Printf("Alpacon refuses the server %s of the earlier registration, so this host is registered as a new one. %s\n",
					prior.ID, p.failed.causes())
			} else if known && same {
				fmt.Printf("It is not clear whether Alpacon still has the server %s of the earlier registration: %v\n", prior.ID, p.failed.err)
			}
		}
		switch {
		case known && same && (!inConfig || !p.failed.refused()):
			fmt.Println("Finishing the registration that an earlier run started.")
			printKept(pending, request.Name, request.Tags)
		case inConfig:
			// The configuration names that server, and --force gives it up. Its binding
			// stays with the host that registered.
			err, found = p.store.FinishRegistration(ctx, prior.ID), false
		case !known && !force:
			return nil, errors.New("an earlier registration is not finished, and it is not clear that it was made on this host; " +
				"use --force to register this host as a new server")
		default:
			// The earlier one came with a copied disk.
			err, found = p.store.AbandonRegistration(ctx, pending.ID), false
		}
		if err != nil {
			return nil, fmt.Errorf("end the earlier registration: %w", err)
		}
	}
	var registered primary.Registered
	attempt := pending.Attempt
	if found {
		registered.ID = pending.ServerID
	} else {
		attempt, err = p.store.NewRegistration(ctx)
		if err != nil {
			return nil, fmt.Errorf("prepare the registration: %w", err)
		}
		attempt, err = p.store.SealRegistration(ctx, attempt.ID, identity.Registration{
			Name: request.Name, Platform: request.Platform, Tags: request.Tags, Fingerprint: fingerprint, WorkspaceID: p.workspace.ID,
		})
		if err != nil {
			return nil, fmt.Errorf("save the registration: %w", err)
		}
	}
	if registered.ID == "" {
		registered, err = p.registrar.Register(ctx, p.store, p.workspace, attempt, found)
		if err != nil {
			return nil, p.refused(ctx, attempt.ID, err)
		}
		if err := p.store.BindRegistration(ctx, attempt.ID, p.workspace.ID, registered.ID, noCloudProbe); err != nil {
			return nil, fmt.Errorf("save the new server: %w", err)
		}
	}
	secret, err := p.store.RegistrationSecret(ctx, attempt.ID)
	if err != nil {
		return nil, err
	}
	return &RegisterResponse{ID: registered.ID, Key: secret, Name: registered.Name}, nil
}

// refused ends an attempt that can never succeed, so that the next run starts a
// new one with what the operator corrected.
func (p *protectedRegistration) refused(ctx context.Context, attempt string, err error) error {
	refusal, ok := errors.AsType[*primary.RefusedError](err)
	if !ok {
		return err
	}
	err = explain(err)
	if !refusal.Known {
		// Also with --force: the server may exist, and a proxy says nothing about it.
		switch status := refusal.StatusCode; {
		case status < http.StatusBadRequest, status == http.StatusUnauthorized, status == http.StatusPaymentRequired:
			return err // it says enough: the address to use, the token or the plan
		}
		return fmt.Errorf("%w\nthis answer has no Alpacon error code that is known here, so a proxy may have sent it; "+
			"this attempt stays saved, and when you run the same command again, it sends the same one", err)
	}
	if refusal.Unsure && (refusal.StatusCode == http.StatusBadRequest || refusal.StatusCode == http.StatusForbidden) && !force {
		return fmt.Errorf("%w\nan earlier try got no answer, so Alpacon may already have this server; run the command again with the token of that try, "+
			"or use --force to give it up and register a new server", err)
	}
	if refusal.Unsure && force {
		return errors.Join(fmt.Errorf("%w\nthe earlier try was given up; if its server is in Alpacon, remove it there, and run the command again for a new one", err),
			p.store.AbandonRegistration(ctx, attempt))
	}
	conflict := refusal.StatusCode == http.StatusConflict && !refusal.Ended
	if conflict && !force {
		return fmt.Errorf("%w\nthis attempt stays saved; use --force to give it up", err)
	}
	if refusal.Ended || conflict {
		return errors.Join(err, p.store.AbandonRegistration(ctx, attempt))
	}
	return err
}

// explain gives a refusal the text that registration has always had for it.
func explain(err error) error {
	if refusal, ok := errors.AsType[*primary.RefusedError](err); ok && refusal.StatusCode == http.StatusPaymentRequired {
		return errors.New(migrate.PlanLimitMessage(refusal.Body, serverURL))
	}
	return err
}
