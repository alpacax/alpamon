package updater

import (
	"net/url"
	"slices"
	"strings"
)

const alpamonMirrorHost = "packages.alpacax.com"

var alpamonRepoURLs = []string{
	"packagecloud.io/alpacax/alpamon/",
	"packagecloud.io/alpacax/alpamon-latest/",
	"packagecloud.io/alpacax/alpamon-dev/",
	alpamonMirrorHost + "/apt/stable/",
	alpamonMirrorHost + "/apt/latest/",
	alpamonMirrorHost + "/apt/dev/",
	alpamonMirrorHost + "/yum/stable/",
	alpamonMirrorHost + "/yum/latest/",
	alpamonMirrorHost + "/yum/dev/",
}

// ContainsAlpamonRepo reports whether s names an Alpamon channel repository.
func ContainsAlpamonRepo(s string) bool {
	if slices.ContainsFunc(alpamonRepoURLs, func(repo string) bool {
		return !strings.HasPrefix(repo, alpamonMirrorHost) && strings.Contains(s, repo)
	}) {
		return true
	}
	if !strings.Contains(s, "//"+alpamonMirrorHost+"/") {
		return false
	}
	for field := range strings.FieldsSeq(s) {
		if key, value, ok := strings.Cut(field, "="); ok && !strings.ContainsAny(key, ":/") {
			field = value
		}
		if key, value, ok := strings.Cut(field, ":"); ok && strings.EqualFold(key, "URIs") {
			field = value
		}
		if len(field) >= 2 && field[0] == '"' && field[len(field)-1] == '"' {
			field = field[1 : len(field)-1]
		}
		source, err := url.Parse(field)
		if err != nil || source.Host != alpamonMirrorHost || source.User != nil {
			continue
		}
		base := source.Host + source.EscapedPath()
		if slices.ContainsFunc(alpamonRepoURLs, func(repo string) bool {
			return strings.HasPrefix(base, repo) || base == strings.TrimSuffix(repo, "/")
		}) {
			return true
		}
	}
	return false
}
