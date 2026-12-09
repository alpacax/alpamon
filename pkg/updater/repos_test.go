package updater

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestContainsAlpamonRepo_MirrorChannels(t *testing.T) {
	const mirror = "https://packages.alpacax.com/"
	tests := []struct {
		name   string
		format string
	}{
		{"apt list with slash", "deb [signed-by=/usr/share/keyrings/alpamon.gpg] " + mirror + "apt/%s/ any main"},
		{"apt list without slash", "deb " + mirror + "apt/%s any main"},
		{"apt list with quoted URI", `deb "` + mirror + `apt/%s/" any main`},
		{"deb822 with slash", "URIs: " + mirror + "apt/%s/"},
		{"deb822 without slash", "URIs: " + mirror + "apt/%s"},
		{"deb822 without a space", "URIs:" + mirror + "apt/%s"},
		{"rpm basearch without slash", "baseurl=" + mirror + "yum/%s/$basearch"},
		{"rpm basearch with slash", "baseurl=" + mirror + "yum/%s/$basearch/"},
		{"rpm x86_64 with slash", "baseurl=" + mirror + "yum/%s/x86_64/"},
		{"rpm x86_64 without slash", "baseurl=" + mirror + "yum/%s/x86_64"},
		{"rpm aarch64 with slash", "baseurl=" + mirror + "yum/%s/aarch64/"},
		{"rpm aarch64 without slash", "baseurl=" + mirror + "yum/%s/aarch64"},
	}
	for _, channel := range []string{"stable", "latest", "dev"} {
		for _, tt := range tests {
			t.Run(channel+"/"+tt.name, func(t *testing.T) {
				assert.True(t, ContainsAlpamonRepo(fmt.Sprintf(tt.format, channel)))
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
		{"longer channel name", "deb https://packages.alpacax.com/apt/stable-foo/ any main", false},
		{"host suffix", "URIs: https://packages.alpacax.com.evil.example/apt/stable/", false},
		{"host prefix", "baseurl=https://evilpackages.alpacax.com/yum/stable/$basearch", false},
		{"unrelated path", "deb https://packages.alpacax.com/kubectl/ any main", false},
		{"nested in a path", "URIs: https://example.org//packages.alpacax.com/apt/stable/", false},
		{"URL in query", "baseurl=https://example.org/?url=https://packages.alpacax.com/yum/stable/$basearch", false},
		{"URL with no scheme", "URIs: //packages.alpacax.com/apt/stable/", true},
		{"Packagecloud substring", "packagecloud.io/alpacax/alpamon/", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, ContainsAlpamonRepo(tt.source))
		})
	}
}
