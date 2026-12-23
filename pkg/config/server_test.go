package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/ini.v1"
)

func writeServerConf(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "alpamon.conf")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func TestReadServer_Valid(t *testing.T) {
	p := writeServerConf(t, "[server]\nurl = https://alpacon.example.com\nid = srv-1\nkey = k-1\n")
	s, err := ReadServer(p)
	require.NoError(t, err)
	assert.Equal(t, "https://alpacon.example.com", s.URL)
	assert.Equal(t, "srv-1", s.ID)
	assert.Equal(t, "k-1", s.Key)
}

func TestReadServer_TrimsWhitespace(t *testing.T) {
	p := writeServerConf(t, "[server]\nurl =   https://x   \nid =  abc \nkey = def\n")
	s, err := ReadServer(p)
	require.NoError(t, err)
	assert.Equal(t, "https://x", s.URL)
	assert.Equal(t, "abc", s.ID)
}

func TestReadServer_Errors(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "missing [server] section", body: "[other]\nx = 1\n"},
		{name: "missing url", body: "[server]\nid = abc\nkey = def\n"},
		{name: "missing id", body: "[server]\nurl = https://x\nkey = def\n"},
		{name: "missing key", body: "[server]\nurl = https://x\nid = abc\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ReadServer(writeServerConf(t, tt.body))
			assert.Error(t, err)
		})
	}
}

func TestReadServer_NonexistentFile(t *testing.T) {
	_, err := ReadServer(filepath.Join(t.TempDir(), "does-not-exist.conf"))
	assert.Error(t, err)
}

func TestReadSSLParity(t *testing.T) {
	level := zerolog.GlobalLevel()
	t.Cleanup(func() { zerolog.SetGlobalLevel(level) })
	bundle := filepath.Join(t.TempDir(), "bundle.pem")
	require.NoError(t, os.WriteFile(bundle, nil, 0600))
	for _, tc := range []struct {
		value            string
		verify, explicit bool
	}{
		{"", true, false}, {"verify =", true, false}, {"verify = typo", true, false},
		{"verify = true", true, true}, {"verify = on", true, true},
		{"verify = false", false, true}, {"verify = 0", false, true},
		{"verify = true\nverify = off", false, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			path := writeServerConf(t, "[server]\nurl = https://localhost\nid = test\nkey = test\n[ssl]\nca_cert = "+bundle+"\n"+tc.value)
			verify, ca := ReadSSL(path)
			assert.Equal(t, tc.verify, verify)
			assert.Equal(t, bundle, ca)
			settings := LoadConfig([]string{path}, "/ws", "/control")
			assert.Equal(t, tc.explicit && verify, settings.SSLVerify)
			selected, server, roots, err := settings.UpgradeTLS()
			require.NoError(t, err)
			assert.Equal(t, path, selected)
			if tc.explicit {
				assert.Empty(t, server)
			} else {
				assert.Equal(t, "https://localhost", server)
				assert.Equal(t, ca, roots)
			}
		})
	}
}

func TestRenderConf_RoundTripsThroughReadServer(t *testing.T) {
	out, err := RenderConf(ServerConfig{URL: "https://x.example.com", ID: "srv-1", Key: "k-1"}, true, "/etc/ssl/ca.pem")
	require.NoError(t, err)
	for _, want := range []string{
		"url = https://x.example.com",
		"id = srv-1",
		"key = k-1",
		"verify = true",
		"ca_cert = /etc/ssl/ca.pem",
		"debug = false",
	} {
		assert.Contains(t, out, want)
	}

	// What RenderConf writes, ReadServer must parse back identically.
	got, err := ReadServer(writeServerConf(t, out))
	require.NoError(t, err)
	assert.Equal(t, "https://x.example.com", got.URL)
	assert.Equal(t, "srv-1", got.ID)
	assert.Equal(t, "k-1", got.Key)
}

func TestRenderConf_OmitsCACertWhenEmpty(t *testing.T) {
	out, err := RenderConf(ServerConfig{URL: "https://x", ID: "a", Key: "b"}, false, "")
	require.NoError(t, err)
	assert.NotContains(t, out, "ca_cert")
	assert.Contains(t, out, "verify = false")
}

func TestReplaceCredentialsKeepsTheRest(t *testing.T) {
	path := writeServerConf(t, "# managed by hand\n[server]\nurl = https://x/\nid = old\nkey = old-key\n\n[ssl]\nverify = true\nca_cert = /etc/ca#1.pem\n\n[pool]\nmax_workers = 7\n")
	before, err := ini.Load(path)
	require.NoError(t, err)
	conf, err := OpenServer(path)
	require.NoError(t, err)
	body, err := conf.ReplaceCredentials("new", "new_key-1")
	require.NoError(t, err)
	assert.Contains(t, string(body), "# managed by hand")
	after, err := ini.Load(body)
	require.NoError(t, err)
	before.Section("server").Key("id").SetValue("new")
	before.Section("server").Key("key").SetValue("new_key-1")
	for _, section := range before.Sections() {
		assert.Equal(t, section.KeysHash(), after.Section(section.Name()).KeysHash(), section.Name())
	}

	_, err = OpenServer(writeServerConf(t, "[ssl]\nverify = true\n"))
	require.Error(t, err)
}
