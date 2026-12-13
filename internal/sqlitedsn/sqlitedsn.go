// Package sqlitedsn builds the SQLite data source name pkg/db opens its database with. It sits under
// internal/ so pkg/db and its test helpers share one DSN without adding to pkg/'s public API.
package sqlitedsn

import (
	"net/url"
	"path/filepath"
	"strings"
)

// File escapes a filesystem path as a SQLite file URI. Encode delimiters so
// SQLite cannot interpret part of the installation path as URI options.
func File(path string) string {
	volume := filepath.VolumeName(path)
	path = filepath.ToSlash(path)
	switch {
	case strings.HasPrefix(path, "//"):
		path = "//" + path // An empty URI authority preserves an absolute UNC path.
	case volume != "" && filepath.IsAbs(path):
		path = "/" + path
	}
	return "file:" + (&url.URL{Path: path}).EscapedPath()
}

// For returns the data source name for the database at path, with foreign keys enabled.
func For(path string) string {
	return File(path) + "?cache=shared&_pragma=foreign_keys(1)"
}
