//go:build !linux

package authstate

// The Linux PAM plugin owns the consumer side of this contract.
func Arm() error   { return nil }
func Clear() error { return nil }

func Present() (bool, error) { return false, nil }
