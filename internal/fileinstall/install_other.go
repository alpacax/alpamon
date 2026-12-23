//go:build !linux

package fileinstall

import "errors"

type host struct{}

var system host

func (host) install(*Request) error {
	return errors.New("this command is available on Linux only")
}

// Available is false: the packages that install ProgramPath are for Linux.
func Available() bool { return false }
