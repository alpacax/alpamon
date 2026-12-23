package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"text/template"

	"gopkg.in/ini.v1"
)

// confTemplate is the on-disk alpamon.conf layout ([server]/[ssl]/[logging];
// ca_cert is omitted when empty). Compiled once at init via template.Must—a
// parse failure here is a programmer error in this static template, not a
// runtime condition, so panicking at startup is appropriate.
var confTemplate = template.Must(template.New("conf").Parse(`[server]
url = {{ .URL }}
id = {{ .ID }}
key = {{ .Key }}

[ssl]
verify = {{ .Verify }}
{{- if .CACert }}
ca_cert = {{ .CACert }}
{{- end }}

[logging]
debug = false
`))

// ServerConfig is the [server] section of alpamon.conf: the identity and
// credentials an already-registered agent uses to authenticate back to Alpacon.
// It is embedded in Config so the on-disk schema is declared exactly once.
type ServerConfig struct {
	URL string `ini:"url"`
	ID  string `ini:"id"`
	Key string `ini:"key"`
}

// NormalizeServerURL removes the optional trailing slash from the base URL.
func NormalizeServerURL(url string) string {
	return strings.TrimSuffix(url, "/")
}

// ServerFile is a configuration as it was read once.
type ServerFile struct {
	ServerConfig
	file *ini.File
}

// ReadServer parses path as INI and returns the [server] url/id/key. Unlike
// LoadConfig it returns a normal error (no log.Fatal) so callers on recovery
// paths (migrate, unregister) can degrade gracefully—e.g. treat a missing or
// malformed config as "nothing to clean up".
func ReadServer(path string) (*ServerConfig, error) {
	f, err := OpenServer(path)
	if err != nil {
		return nil, err
	}
	return &f.ServerConfig, nil
}

// OpenServer is ReadServer for a caller that also changes the configuration.
func OpenServer(path string) (*ServerFile, error) {
	f, err := ini.Load(path)
	if err != nil {
		return nil, fmt.Errorf("parse conf: %w", err)
	}
	section, err := f.GetSection("server")
	if err != nil {
		return nil, errors.New("[server] section missing")
	}
	get := func(name string) string {
		k, err := section.GetKey(name)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(k.String())
	}
	s := &ServerFile{ServerConfig: ServerConfig{URL: get("url"), ID: get("id"), Key: get("key")}, file: f}
	if s.URL == "" {
		return nil, errors.New("url not found in [server] section")
	}
	if s.ID == "" || s.Key == "" {
		return nil, errors.New("id/key not found in [server] section")
	}
	return s, nil
}

// ReadSSL reads the [ssl] section (verify, ca_cert) from path. Best-effort: a
// missing or invalid verify key defaults to true independently of ca_cert, so
// callers can use it as a sane TLS baseline. Recovery paths (unregister,
// register --force) use it so the DELETE to a server speaks that server's own
// TLS settings rather than whatever flags the current invocation defaulted to.
func ReadSSL(path string) (verify bool, caCert string) {
	f, err := ini.Load(path)
	if err != nil {
		return true, ""
	}
	verify, _, caCert = readSSL(f)
	return verify, caCert
}

func readSSL(f *ini.File) (verify, explicit bool, caCert string) {
	verify = true
	section, err := f.GetSection("ssl")
	if err != nil {
		return true, false, ""
	}
	if k, err := section.GetKey("verify"); err == nil {
		if b, perr := k.Bool(); perr == nil {
			verify, explicit = b, true
		}
	}
	if k, err := section.GetKey("ca_cert"); err == nil {
		caCert = strings.TrimSpace(k.String())
	}
	return verify, explicit, caCert
}

// UpgradeTLS reads the file the next start would use. An empty server URL
// means the upgrade does not change the host's verification policy.
func (s Settings) UpgradeTLS() (path, serverURL, caCert string, err error) {
	path = s.ConfigPath
	if len(s.configFiles) != 0 {
		path = firstConfigFile(s.configFiles)
		if path == "" {
			return s.ConfigPath, "", "", errors.New("no configuration file")
		}
	} else if path == "" {
		// Library callers without a file-backed configuration.
		return "", "", "", nil
	}
	f, err := ini.Load(path)
	if err != nil {
		return path, "", "", err
	}
	_, explicit, caCert := readSSL(f)
	if explicit {
		return path, "", "", nil
	}
	u, err := url.Parse(f.Section("server").Key("url").String())
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return path, "", "", errors.New("invalid server URL")
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return path, "", "", errors.New("invalid server port")
		}
	}
	if u.Scheme == "http" {
		return path, "", "", nil
	}
	// The probe needs only the origin. Keep userinfo, path and query out of both requests.
	origin := &url.URL{Scheme: u.Scheme, Host: u.Host}
	return path, origin.String(), caCert, nil
}

// RenderConf produces the alpamon.conf body for the given server identity and
// SSL settings. It is the single source of truth for the on-disk config format,
// shared by register and migrate so the two cannot drift.
func RenderConf(s ServerConfig, sslVerify bool, caCertPath string) (string, error) {
	var buf bytes.Buffer
	if err := confTemplate.Execute(&buf, map[string]any{
		"URL":    s.URL,
		"ID":     s.ID,
		"Key":    s.Key,
		"Verify": sslVerify,
		"CACert": caCertPath,
	}); err != nil {
		return "", fmt.Errorf("render conf: %w", err)
	}
	return buf.String(), nil
}

// ReplaceCredentials returns the configuration with another server id and key.
// Everything else in it stays.
func (s *ServerFile) ReplaceCredentials(id, key string) ([]byte, error) {
	section := s.file.Section("server")
	section.Key("id").SetValue(id)
	section.Key("key").SetValue(key)
	var buf bytes.Buffer
	if _, err := s.file.WriteTo(&buf); err != nil {
		return nil, fmt.Errorf("render conf: %w", err)
	}
	return buf.Bytes(), nil
}
