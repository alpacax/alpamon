package utils

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strings"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
)

// IsServerURL reports whether u has server's scheme and host:port, the only
// URLs the agent sends its key to.
func IsServerURL(u, server *url.URL) bool {
	return strings.EqualFold(u.Scheme, server.Scheme) && strings.EqualFold(u.Host, server.Host)
}

var errRedirects = errors.New("stopped after 10 redirects")

// ServerOnlyAuthorization returns an http.Client CheckRedirect that follows up
// to 10 redirects, as the default policy does, and drops the Authorization
// header, the lease and the proofs from any hop that is not on server. Go's own
// policy keeps them across a port change, a subdomain and a switch from https
// to http.
func ServerOnlyAuthorization(server *url.URL) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errRedirects
		}
		if !IsServerURL(req.URL, server) {
			req.Header.Del("Authorization")
			agentlease.Strip(req.Header)
		}
		return nil
	}
}

// OriginOnlyAuthorization is an http.Client CheckRedirect that follows up to
// 10 redirects and drops the Authorization header from any hop that leaves the
// first request's scheme and host:port. It is for clients without a fixed
// server URL.
func OriginOnlyAuthorization(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	return ServerOnlyAuthorization(via[0].URL)(req, via)
}

// HostOnlyURLError rewrites a *url.Error to name only the host of its URL,
// whose path and query may carry a token or a signature. Other errors are
// returned as is.
func HostOnlyURLError(err error) error {
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		return err
	}
	host := "invalid"
	if u, perr := url.Parse(urlErr.URL); perr == nil && u.Host != "" {
		host = u.Host
	}
	return fmt.Errorf("%s %s: %w", urlErr.Op, host, withoutHeader(urlErr.Err))
}

// errReply stands for an error that may quote the server's reply. A redirect header in
// it can hold a path and query that carry a token or a signature.
var errReply = errors.New("the server gave no valid answer")

// withoutHeader replaces an error of net/http that quotes a header of the reply.
func withoutHeader(err error) error {
	if _, ok := errors.AsType[textproto.ProtocolError](err); ok || strings.Contains(err.Error(), "failed to parse Location header") {
		return errReply
	}
	return err
}

// DownloadFailure returns what may be shown of an error of net/http for a request of
// ctx: that ctx ended, that the network, TLS or a proxy failed, or a fixed text. Any other
// error may quote the server's reply, so errReply stands for it.
func DownloadFailure(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil && errors.Is(err, cause) {
		return cause
	}
	text := err.Error()
	if strings.HasPrefix(text, "tls: ") { // fails before there is a reply
		return err
	}
	for code := http.StatusBadRequest; code < 600; code++ { // how a proxy refused
		if text != "" && text == http.StatusText(code) {
			return err
		}
	}
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		if _, ok := cause.(*url.Error); ok { // names a whole address
			return errReply
		}
		_, network := cause.(net.Error)
		if !network && !slices.Contains([]error{io.EOF, io.ErrUnexpectedEOF, http.ErrSchemeMismatch, errRedirects}, cause) {
			continue
		}
		switch strings.TrimSuffix(text, cause.Error()) {
		case "", "net/http: HTTP/1.x transport connection broken: ", "net/http: Transport failed to read from server: ":
			return err
		}
		return cause
	}
	return errReply
}
