package sudopolicy

func OpenWriter(path, workspace string) (func(bool, int) error, bool, error) { return nil, false, nil }
func Revoke(path string) error                                               { return nil }
