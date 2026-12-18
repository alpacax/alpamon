package updater

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/alpacax/alpamon/v2/pkg/wsclient"
	"github.com/gorilla/websocket"
)

const (
	probeTimeout = 10 * time.Second

	// The server matches these first lines to distinguish a refused agent
	// upgrade from a skipped OS update.
	upgradeStoppedPrefix      = "Upgrade stopped before installation: TLS check failed."
	SystemUpdateSkippedPrefix = "System update skipped: TLS check failed and Alpamon could not be held back."
)

// TLSPreflightError carries only the public upgrade result. Transport errors
// can contain the server URL, proxy credentials or certificate contents.
type TLSPreflightError struct {
	path, cause string
}

func (e *TLSPreflightError) Error() string {
	path := strings.NewReplacer("\r", `\r`, "\n", `\n`).Replace(e.path)
	advice := fmt.Sprintf("Add to [ssl] in %s: verify = true and ca_cert = /path/to/ca.pem", path)
	switch e.cause {
	case "route unavailable":
		advice = "Retry, and check the network and proxy. Configuration file: " + path
	case "configuration unreadable":
		advice = "Check the configuration file and server URL in " + path
	}
	return fmt.Sprintf(upgradeStoppedPrefix+" %s. %s. "+
		"See https://docs.alpacax.com/reference/agent-configuration/#tls-verification.", e.cause, advice)
}

// CheckUpgradeTLS tests the next start's trust policy without using the
// running session, which can still have verification disabled.
func CheckUpgradeTLS(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	path, server, ca, err := config.GlobalSettings.UpgradeTLS()
	if err != nil {
		return &TLSPreflightError{path, "configuration unreadable"}
	}
	if server == "" {
		return nil
	}
	cfg, err := utils.NewTLSConfig(true, ca)
	if err != nil {
		return &TLSPreflightError{path, "invalid bundle"}
	}
	if err := probeRoutes(ctx, server, cfg); err != nil {
		cause := "route unavailable"
		var name x509.HostnameError
		var invalid x509.CertificateInvalidError
		var unknown x509.UnknownAuthorityError
		switch {
		case errors.As(err, &name), errors.As(err, &invalid) && invalid.Reason == x509.Expired:
			cause = "name/date mismatch"
		case errors.As(err, &unknown):
			cause = "unknown issuer"
		}
		return &TLSPreflightError{path, cause}
	}
	return nil
}

func probeRoutes(ctx context.Context, origin string, cfg *tls.Config) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, origin+"/", nil)
	if err != nil {
		return err
	}
	// The transport can finish dialing after the request returns. Bound
	// the socket itself by the same deadline, including proxy negotiation.
	deadline, _ := ctx.Deadline()
	tr := http.Transport{
		Proxy: http.ProxyFromEnvironment, TLSClientConfig: cfg, DisableKeepAlives: true,
		TLSHandshakeTimeout: probeTimeout,
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			conn, err := (&net.Dialer{Deadline: deadline}).DialContext(dialCtx, network, addr)
			if err != nil {
				return nil, err
			}
			if err := conn.SetDeadline(deadline); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		},
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return probeWebSocket(ctx, config.WebSocketBase(origin)+"/", cfg)
}

func probeWebSocket(ctx context.Context, target string, cfg *tls.Config) (err error) {
	d, finish := wsclient.Abortable(ctx, &websocket.Dialer{
		Proxy:            utils.WebsocketProxy,
		TLSClientConfig:  cfg,
		HandshakeTimeout: probeTimeout,
	})
	defer finish()
	// As in wsclient.Dial, gorilla can panic on a CONNECT denial without a reason phrase.
	defer func() {
		if recover() != nil {
			err = errors.New("invalid WebSocket proxy response")
		}
	}()
	conn, response, err := d.DialContext(ctx, target, nil)
	if conn != nil {
		_ = conn.Close()
	}
	// A rejected anonymous upgrade still proves the TLS handshake succeeded.
	if response != nil {
		_ = response.Body.Close()
		return ctx.Err()
	}
	return err
}
