package scheduler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/planstep"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/signing"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/rs/zerolog/log"
)

const (
	checkSessionURL          = "/api/servers/servers/-/"
	MaxRetryTimeout          = 3 * 24 * time.Hour
	DefaultRequestTimeout    = 10 * time.Second // a routine call to the console API
	MaxExposureResponseBytes = 64 << 10
	multipartMaxRespSize     = 1 << 20          // 1 MiB; read +1 to detect over-limit explicitly
	minTimeout               = time.Millisecond // below this, a caller passed a bare integer, which Go reads as nanoseconds
)

// ErrExposureResponseTooLarge marks a response that cannot be retried within
// the current exposure read.
var ErrExposureResponseTooLarge = errors.New("exposure response too large")

// ErrExposureRequest marks a request that cannot be built or sent as configured.
var ErrExposureRequest = errors.New("invalid exposure request")

type responsePolicy struct {
	limit           int64
	rejectRedirects bool
}

func InitSession() *Session {
	session := &Session{
		BaseURL: config.GlobalSettings.ServerURL,
		agentID: config.GlobalSettings.ID,
	}

	client := http.Client{}

	transport, err := utils.NewTransport()
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to load the CA certificate.")
	}
	client.Transport = transport
	// Send the agent key only to the configured server, across redirects too.
	if server, err := url.Parse(config.GlobalSettings.ServerURL); err == nil && server.Host != "" {
		client.CheckRedirect = utils.ServerOnlyAuthorization(server)
	} else {
		client.CheckRedirect = utils.OriginOnlyAuthorization
	}

	session.Client = &client
	session.Authorization = fmt.Sprintf(`id="%s", key="%s"`, config.GlobalSettings.ID, config.GlobalSettings.Key)

	return session
}

// CheckSession waits until Alpacon answers for this server and reports whether
// it is commissioned. It ends the process when ctx ends first.
func (session *Session) CheckSession(ctx context.Context) bool {
	commissioned, err := session.WaitCommissioned(ctx)
	if err != nil {
		log.Error().Msg("Session check cancelled or timed out.")
		os.Exit(1)
	}
	return commissioned
}

// WaitCommissioned is CheckSession for a caller that outlives a canceled ctx.
func (session *Session) WaitCommissioned(ctx context.Context) (bool, error) {
	timeout := 0 * time.Second
	ctxWithTimeout, cancel := context.WithTimeout(ctx, MaxRetryTimeout)
	defer cancel()

	for {
		select {
		case <-ctxWithTimeout.Done():
			return false, ctxWithTimeout.Err()
		case <-time.After(timeout):
			resp, statusCode, err := session.Get(checkSessionURL, 5*time.Second)
			if err != nil || statusCode != http.StatusOK {
				log.Debug().Err(err).Msgf("Failed to connect to %s, will try again in %ds.", config.GlobalSettings.ServerURL, int(timeout.Seconds()))
			} else {
				var response map[string]any
				err = json.Unmarshal(resp, &response)
				if err != nil {
					log.Debug().Err(err).Msgf("Failed to unmarshal JSON, will try again in %ds.", int(timeout.Seconds()))
				} else {
					if commissioned, ok := response["commissioned"].(bool); ok {
						return commissioned, nil
					}
				}
			}
			if timeout == 0 { // first time
				timeout = config.MinConnectInterval
			}
			timeout *= 2
			if timeout > config.MaxConnectInterval {
				timeout = config.MaxConnectInterval
			}
		}
	}
}

func (session *Session) newRequest(method, url string, rawBody any) (*http.Request, error) {
	var body io.Reader
	if rawBody != nil {
		switch v := rawBody.(type) {
		case string:
			body = strings.NewReader(v)
		case []byte:
			body = bytes.NewReader(v)
		default:
			jsonBody, err := json.Marshal(rawBody)
			if err != nil {
				return nil, err
			}
			body = bytes.NewReader(jsonBody)
		}
	}

	return http.NewRequest(method, utils.JoinPath(session.BaseURL, url), body)
}

func checkTimeout(timeout time.Duration) error {
	if timeout < minTimeout {
		return fmt.Errorf("request timeout %v is too short; pass a duration such as 10*time.Second", timeout)
	}
	return nil
}

func (session *Session) observeServerDate(resp *http.Response, observe func(time.Time)) {
	if observe == nil || !serverTimeMethod(resp.Request) || resp.Header.Values("Age") != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 ||
		resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || resp.Request == nil ||
		session.Authorization == "" || resp.Request.Header.Get("Authorization") != session.Authorization {
		return
	}
	server, err := url.Parse(session.BaseURL)
	if err != nil || server.Scheme != "https" || resp.Request.URL.Scheme != "https" ||
		!strings.EqualFold(server.Host, resp.Request.URL.Host) {
		return
	}
	if date, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		observe(date)
	}
}

func serverTimeMethod(req *http.Request) bool {
	if req == nil {
		return false
	}
	switch req.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

func (session *Session) do(req *http.Request, timeout time.Duration) ([]byte, int, error) {
	body, statusCode, _, err := session.doWithHeader(req, timeout, responsePolicy{})
	return body, statusCode, err
}

// doWithHeader is do that also returns the response headers. The timeout is
// bounded by req's own context, so a caller can cancel the request early.
func (session *Session) doWithHeader(req *http.Request, timeout time.Duration, policy responsePolicy) ([]byte, int, http.Header, error) {
	if err := checkTimeout(timeout); err != nil {
		return nil, 0, nil, err
	}
	ctx, cancel := context.WithTimeout(req.Context(), timeout)
	defer cancel()

	grant, err := agentlease.Agent.Wait(ctx)
	if err != nil {
		return nil, 0, nil, err
	}
	req = req.WithContext(ctx)
	req.Header = grant.Apply(req.Header)

	req.Header.Set("Authorization", session.Authorization)
	req.Header.Set("User-Agent", utils.GetUserAgent("alpamon"))

	if req.Method == http.MethodPost || req.Method == http.MethodPut || req.Method == http.MethodPatch {
		req.Header.Set("Content-Type", "application/json")
	}

	client := *session.Client
	if policy.rejectRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	var observe func(time.Time)
	if session.agentID != "" && req.URL.Scheme == "https" && serverTimeMethod(req) {
		environment := signing.ResolveAuthEnv(session.BaseURL)
		if environment == "" {
			environment = "prod"
		}
		observe = planstep.ServerTimeRequest(session.agentID, environment)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, nil, err
	}

	defer func() { _ = resp.Body.Close() }()
	session.observeServerDate(resp, observe)

	if policy.rejectRedirects && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, resp.StatusCode, resp.Header, errors.New("exposure redirect rejected")
	}
	var reader io.Reader = resp.Body
	if policy.limit > 0 {
		reader = io.LimitReader(reader, policy.limit+1)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, resp.StatusCode, resp.Header, err
	}

	if policy.limit > 0 && int64(len(body)) > policy.limit {
		return nil, resp.StatusCode, resp.Header, ErrExposureResponseTooLarge
	}
	return body, resp.StatusCode, resp.Header, nil
}

func (session *Session) RequestWithHeaders(method, url string, rawBody any, timeout time.Duration, headers Headers) ([]byte, int, http.Header, error) {
	req, err := session.newRequest(method, url, rawBody)
	if err != nil {
		return nil, 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	return session.doWithHeader(req, timeout, responsePolicy{})
}

func (session *Session) Get(url string, timeout time.Duration) ([]byte, int, error) {
	req, err := session.newRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}

	return session.do(req, timeout)
}

// GetWithContext binds a GET request to the caller's cancellation.
func (session *Session) GetWithContext(ctx context.Context, url string, timeout time.Duration) ([]byte, int, error) {
	req, err := session.newRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	return session.do(req.WithContext(ctx), timeout)
}

func (session *Session) Post(url string, rawBody any, timeout time.Duration) ([]byte, int, error) {
	req, err := session.newRequest(http.MethodPost, url, rawBody)
	if err != nil {
		return nil, 0, err
	}

	return session.do(req, timeout)
}

// PostWithContext is Post bound to ctx that also returns the response
// headers, for a caller that must stop with its owner or read Retry-After.
func (session *Session) PostWithContext(ctx context.Context, url string, rawBody any, timeout time.Duration) ([]byte, int, http.Header, error) {
	req, err := session.newRequest(http.MethodPost, url, rawBody)
	if err != nil {
		return nil, 0, nil, err
	}

	return session.doWithHeader(req.WithContext(ctx), timeout, responsePolicy{})
}

func (session *Session) Patch(url string, rawBody any, timeout time.Duration) ([]byte, int, error) {
	req, err := session.newRequest(http.MethodPatch, url, rawBody)
	if err != nil {
		return nil, 0, err
	}

	return session.do(req, timeout)
}

func (session *Session) Delete(url string, rawBody any, timeout time.Duration) ([]byte, int, error) {
	req, err := session.newRequest(http.MethodDelete, url, rawBody)
	if err != nil {
		return nil, 0, err
	}

	return session.do(req, timeout)
}

// MultipartRequest issues a POST with a multipart body. Pass contentLength=-1
// to force chunked transfer; pass an exact byte count to use identity TE
// (avoids per-write chunk header overhead). Overwrites req.ContentLength
// unconditionally because http.NewRequest auto-fills it for bytes/strings
// readers, which would defeat a caller's -1 chunked opt-in.
//
// The caller supplies the request deadline through ctx.
//
// A path-only rawURL resolves to the configured server. The agent key goes only
// to the configured server, including across redirects; any other host is
// uploaded to without it.
func (session *Session) MultipartRequest(ctx context.Context, rawURL string, body io.Reader, contentType string, contentLength int64) ([]byte, int, error) {
	server, err := url.Parse(session.BaseURL)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid server URL: %w", err)
	}
	target, err := utils.ResolveServerURL(rawURL, server, server.Scheme)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid upload URL: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), body)
	if err != nil {
		return nil, 0, err
	}
	req.ContentLength = contentLength

	if utils.IsServerURL(target, server) {
		grant, err := agentlease.Agent.Wait(ctx)
		if err != nil {
			return nil, 0, err
		}
		req.Header = grant.Apply(req.Header)
		req.Header.Set("Authorization", session.Authorization)
	}
	req.Header.Set("User-Agent", utils.GetUserAgent("alpamon"))
	req.Header.Set("Content-Type", contentType)

	client := *session.Client
	client.Transport = utils.WithoutKeepAlives(client.Transport)
	serverOnly := utils.ServerOnlyAuthorization(server)
	next := session.Client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := serverOnly(req, via); err != nil {
			return err
		}
		if next != nil {
			return next(req, via)
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, utils.HostOnlyURLError(err)
	}

	defer func() { _ = resp.Body.Close() }()

	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, multipartMaxRespSize+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if int64(len(responseBody)) > multipartMaxRespSize {
		return nil, resp.StatusCode, fmt.Errorf("multipart response too large (>%d bytes)", multipartMaxRespSize)
	}

	return responseBody, resp.StatusCode, nil
}

// PostExposure posts only exposure metadata. It shares the session transport
// (and TLS configuration) but never follows redirects or reads an unbounded
// response. Neither body nor transport errors are logged here.
func (session *Session) PostExposure(ctx context.Context, endpoint string, body any, timeout time.Duration) ([]byte, int, http.Header, error) {
	if err := checkTimeout(timeout); err != nil {
		return nil, 0, nil, errors.Join(ErrExposureRequest, err)
	}
	server, err := url.ParseRequestURI(session.BaseURL)
	if err != nil {
		return nil, 0, nil, errors.Join(ErrExposureRequest, err)
	}
	if server.Host == "" || (server.Scheme != "http" && server.Scheme != "https") {
		return nil, 0, nil, ErrExposureRequest
	}
	req, err := session.newRequest(http.MethodPost, endpoint, body)
	if err != nil {
		return nil, 0, nil, errors.Join(ErrExposureRequest, err)
	}
	return session.doWithHeader(req.WithContext(ctx), timeout, responsePolicy{limit: MaxExposureResponseBytes, rejectRedirects: true})
}
