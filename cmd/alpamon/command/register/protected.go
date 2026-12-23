package register

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/db"
	"github.com/alpacax/alpamon/v2/pkg/identity"
	"github.com/alpacax/alpamon/v2/pkg/identity/primary"
	"github.com/alpacax/alpamon/v2/pkg/migrate"
	"github.com/rs/zerolog/log"
)

// lockWait bounds the wait for a stopping agent to let go of its database.
const lockWait = 10 * time.Second

var (
	identityPathFn       = db.Path
	collectFingerprintFn = identity.CollectFingerprint
)

// protectedRegistration is a registration with an installation key. Until the
// agent starts with it, the store holds it as pending, and the same command
// finishes it after a failure at any point.
type protectedRegistration struct {
	registrar *primary.Registrar
	workspace *primary.Workspace
	store     *identity.Store
	stopped   bool // the running agent was stopped for this
}

// findProtection asks whether the workspace registers servers with an installation
// key. It returns nil when it does not, for a registration as it always was.
func findProtection(ctx context.Context) (*protectedRegistration, error) {
	client, err := createHTTPClient()
	if err != nil {
		return nil, err
	}
	registrar := &primary.Registrar{
		Client: client, ServerURL: config.NormalizeServerURL(serverURL), Authorization: fmt.Sprintf(`token="%s"`, apiToken),
	}
	workspace, err := registrar.Workspace(ctx)
	if err != nil {
		return nil, explain(err)
	}
	if workspace == nil {
		return nil, nil
	}
	if runtime.GOOS == "windows" {
		return nil, errors.New("this workspace registers servers with an installation key, which this version of Alpamon does not support on Windows yet")
	}
	return &protectedRegistration{registrar: registrar, workspace: workspace}, nil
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

// neverStarted reports whether the configuration holds a protected registration
// that the agent has not started with.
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

// checkRegisteredHere refuses a registration that came with a copied disk. Its
// server belongs to the host that registered it.
func checkRegisteredHere(ctx context.Context, server *config.ServerConfig) error {
	client, err := newHTTPClient(config.ReadSSL(configPath))
	if err != nil {
		return err
	}
	return withView(func(view *identity.View) error {
		binding, registered, err := view.Registration(ctx, server.ID)
		if err != nil {
			return fmt.Errorf("read the earlier registration: %w", err)
		}
		current, err := primary.New(primary.Config{
			Client: client, ServerURL: config.NormalizeServerURL(server.URL), ServerID: server.ID,
			Authorization: fmt.Sprintf(`id="%s", key="%s"`, server.ID, server.Key), Fingerprint: collectFingerprintFn,
		}).HostFingerprint(ctx, binding)
		if err != nil {
			return fmt.Errorf("%s holds a registration that was never started, and it could not be checked that this host made it; "+
				"run the same command again later, or use --force to register this host as a new server: %w", configPath, err)
		}
		if same, known := identity.SameHost(registered, current); !known || !same {
			return fmt.Errorf("%s holds a registration that was never started, and this host does not look like the one that made it; "+
				"use --force to register this host as a new server", configPath)
		}
		return nil
	})
}

// forgetRegistration ends a registration that the agent never started with, so that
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
			fmt.Println("Stopping the running alpamon service...")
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
	pending, found, err := p.store.PendingRegistration(ctx, p.workspace.ID)
	if err != nil {
		return nil, fmt.Errorf("read the earlier registration: %w", err)
	}
	if found {
		same, known := identity.SameHost(pending.Fingerprint, fingerprint)
		switch {
		case prior != nil && pending.ServerID == prior.ID:
			// That server is in the configuration, and --force wants another one.
			err, found = p.store.FinishRegistration(ctx, prior.ID), false
		case known && same:
			fmt.Println("Finishing the registration that an earlier run started.")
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
		registered, err = p.registrar.Register(ctx, p.store, p.workspace, attempt)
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
