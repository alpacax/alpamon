package updater

import (
	"net/url"
	"path"
	"slices"
	"strings"
)

const alpamonMirrorHost = "packages.alpacax.com"

// Packagecloud always adds a path segment after the repo name. The trailing
// slash keeps similarly named repositories from matching.
var packagecloudRepos = []string{
	"packagecloud.io/alpacax/alpamon/",
	"packagecloud.io/alpacax/alpamon-latest/",
	"packagecloud.io/alpacax/alpamon-dev/",
}

var aptMirrorChannelPaths = []string{
	"/apt/stable/",
	"/apt/latest/",
	"/apt/dev/",
}

var rpmMirrorChannelPaths = []string{
	"/yum/stable/",
	"/yum/latest/",
	"/yum/dev/",
}

var rpmRepoLocationKeys = map[string]bool{"baseurl": true, "mirrorlist": true, "metalink": true}

// ContainsAlpamonRepo reports whether an APT URI list names an Alpamon channel.
func ContainsAlpamonRepo(s string) bool {
	return ContainsPackagecloudRepo(s) || containsMirrorRepo(s, aptMirrorChannelPaths)
}

// ContainsPackagecloudRepo reports whether s contains a Packagecloud channel URL.
func ContainsPackagecloudRepo(s string) bool {
	return slices.ContainsFunc(packagecloudRepos, func(repo string) bool { return strings.Contains(s, repo) })
}

// ContainsMirrorRPMRepo reports whether an RPM source field lists a mirror channel.
func ContainsMirrorRPMRepo(key, value string) bool {
	return rpmRepoLocationKeys[key] && containsMirrorRepo(strings.ReplaceAll(value, ",", " "), rpmMirrorChannelPaths)
}

func containsMirrorRepo(s string, channelPaths []string) bool {
	for field := range strings.FieldsSeq(s) {
		if len(field) >= 2 && (field[0] == '"' || field[0] == '\'') && field[0] == field[len(field)-1] {
			field = field[1 : len(field)-1]
		}
		source, err := url.Parse(field)
		if err != nil || !strings.EqualFold(source.Hostname(), alpamonMirrorHost) || source.User != nil {
			continue
		}
		var defaultPort string
		switch source.Scheme {
		case "https":
			defaultPort = "443"
		case "http":
			defaultPort = "80"
		default:
			continue
		}
		if source.Host != source.Hostname() && source.Port() != defaultPort {
			continue
		}
		cleanPath := path.Clean(source.Path)
		if slices.ContainsFunc(channelPaths, func(channel string) bool {
			return strings.HasPrefix(cleanPath, channel) || cleanPath == strings.TrimSuffix(channel, "/")
		}) {
			return true
		}
	}
	return false
}
