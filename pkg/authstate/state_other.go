//go:build !linux

package authstate

// The Linux PAM plugin owns the consumer side of this contract.
func ArmDirectory(string, uint32, uint32) error { return nil }
func Clear() error                              { return nil }

func Present() (bool, error) { return false, nil }

func LockListenerDir(string) (func(), error) { return func() {}, nil }
