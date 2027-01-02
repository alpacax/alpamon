//go:build !windows

package utils

// SecureConfigDir is a no-op outside Windows: the packages and tmpfiles.d
// create the directories with root ownership and restrictive modes.
func SecureConfigDir() error { return nil }

func CanCreateUpgradeState() bool          { return false }
func PrepareUpgradeState() (func(), error) { return func() {}, nil }

// ConfigDirSecured is always true outside Windows.
func ConfigDirSecured() bool { return true }

func ensurePlatformDirectories(bool) error { return ensureDirectoriesWithRoot("") }

func PinConfigFiles(bool, ...string) (func(), error)  { return func() {}, nil }
func WriteManagedConfig(string, []byte) (bool, error) { return false, nil }

func PinInstallation() (func(), error) { return func() {}, nil }

func RemoveLocalConfig(string) error { return nil }
