//go:build !windows

package primary

// copySecurity has nothing to do: the same account owns both, with the same mode.
func copySecurity(string, string) error { return nil }
