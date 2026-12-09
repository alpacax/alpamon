package utils

// DefaultVersionResolver implements common.VersionResolver using
// the package host's release pointer and system package queries.
type DefaultVersionResolver struct{}

func NewDefaultVersionResolver() *DefaultVersionResolver {
	return &DefaultVersionResolver{}
}

func (r *DefaultVersionResolver) GetLatestVersion(proxyURL string) (tag, checksumsSHA256 string) {
	return GetLatestVersion(proxyURL)
}

func (r *DefaultVersionResolver) GetPamVersion() string {
	return GetPamVersion()
}

func (r *DefaultVersionResolver) InvalidatePamCache() {
	InvalidatePamCache()
}
