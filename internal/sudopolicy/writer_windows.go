package sudopolicy

import "github.com/alpacax/alpamon/v2/pkg/config"

func OpenWriter(path, credential, retryPath string, registration config.ServerConfig) (func(bool, int) error, bool, error) {
	return nil, false, nil
}
func Revoke(path, retryPath string) error                  { return nil }
func RevokeExcept(path, retryPath, workspace string) error { return nil }
func RevokeWriter(path, retryPath string) error            { return nil }
