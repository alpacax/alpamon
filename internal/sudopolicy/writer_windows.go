package sudopolicy

func OpenWriter(path, workspace, credential, retryPath string) (func(bool, int) error, bool, error) {
	return nil, false, nil
}
func Revoke(path, retryPath string) error                  { return nil }
func RevokeExcept(path, retryPath, workspace string) error { return nil }
