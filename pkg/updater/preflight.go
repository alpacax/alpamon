package updater

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/alpacax/alpamon/v2/pkg/wsclient"
	"github.com/gorilla/websocket"
)

const probeTimeout = 10 * time.Second

// TLSPreflightError carries only the public upgrade result. Transport errors
// can contain the server URL, proxy credentials or certificate contents.
type TLSPreflightError struct {
	path, cause string
}

func (e *TLSPreflightError) Error() string {
	path := strings.NewReplacer("\r", `\r`, "\n", `\n`).Replace(e.path)
	return fmt.Sprintf("Upgrade stopped before installation: TLS check failed. %s. "+
		"Add to [ssl] in %s: verify = true and ca_cert = /path/to/ca.pem. "+
		"See https://docs.alpacax.com/reference/agent-configuration/#tls-verification.", e.cause, path)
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
	if ca != "" {
		// A pipe or device can block the probe indefinitely on read.
		if info, err := os.Stat(ca); err != nil || !info.Mode().IsRegular() {
			return &TLSPreflightError{path, "invalid bundle"}
		}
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
	tr := http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: cfg, DisableKeepAlives: true}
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
