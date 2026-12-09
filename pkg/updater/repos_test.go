package updater

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainsAlpamonRepo_MirrorChannels(t *testing.T) {
	const mirror = "https://packages.alpacax.com/"
	rpmBaseURL := func(s string) bool { return ContainsMirrorRPMRepo("baseurl", s) }
	tests := []struct {
		name   string
		format string
		match  func(string) bool
	}{
		{"apt with slash", mirror + "apt/%s/", ContainsAlpamonRepo},
		{"apt without slash", mirror + "apt/%s", ContainsAlpamonRepo},
		{"apt quoted URI", `"` + mirror + `apt/%s/"`, ContainsAlpamonRepo},
		{"rpm basearch without slash", mirror + "yum/%s/$basearch", rpmBaseURL},
		{"rpm basearch with slash", mirror + "yum/%s/$basearch/", rpmBaseURL},
		{"rpm x86_64 with slash", mirror + "yum/%s/x86_64/", rpmBaseURL},
		{"rpm x86_64 without slash", mirror + "yum/%s/x86_64", rpmBaseURL},
		{"rpm aarch64 with slash", mirror + "yum/%s/aarch64/", rpmBaseURL},
		{"rpm aarch64 without slash", mirror + "yum/%s/aarch64", rpmBaseURL},
	}
	for _, channel := range []string{"stable", "latest", "dev"} {
		for _, tt := range tests {
			t.Run(channel+"/"+tt.name, func(t *testing.T) {
				assert.True(t, tt.match(fmt.Sprintf(tt.format, channel)))
			})
		}
	}
}

func TestContainsAlpamonRepo_MirrorBoundaries(t *testing.T) {
	tests := []struct {
		name   string
		source string
		want   bool
	}{
		{"longer channel name", "https://packages.alpacax.com/apt/stable-foo/", false},
		{"host suffix", "https://packages.alpacax.com.evil.example/apt/stable/", false},
		{"host prefix", "https://evilpackages.alpacax.com/apt/stable/", false},
		{"unrelated path", "https://packages.alpacax.com/kubectl/", false},
		{"nested in a path", "https://example.org//packages.alpacax.com/apt/stable/", false},
		{"URL in query", "https://example.org/?url=https://packages.alpacax.com/apt/stable/", false},
		{"URL with no scheme", "//packages.alpacax.com/apt/stable/", false},
		{"non-HTTP scheme", "ftp://packages.alpacax.com/apt/stable/", false},
		{"mixed-case host", "https://Packages.AlpacaX.COM/apt/stable/", true},
		{"HTTPS default port", "https://packages.alpacax.com:443/apt/stable/", true},
		{"HTTPS alternate port", "https://packages.alpacax.com:8443/apt/stable/", false},
		{"HTTP default port", "http://packages.alpacax.com:80/apt/stable/", true},
		{"HTTPS with HTTP port", "https://packages.alpacax.com:80/apt/stable/", false},
		{"single-quoted URI", "'https://packages.alpacax.com/apt/stable'", true},
		{"path outside the channel", "https://packages.alpacax.com/apt/stable/../../kubectl/", false},
		{"Packagecloud substring", "packagecloud.io/alpacax/alpamon/", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, ContainsAlpamonRepo(tt.source))
		})
	}
}
