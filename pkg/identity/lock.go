package identity

import "errors"

const lockFilename = "alpamon-identity.lock"

// ErrAlreadyRunning indicates another process holds this installation's lock.
var ErrAlreadyRunning = errors.New("installation is already running")
