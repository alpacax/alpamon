package common

import (
	"context"
	"syscall"
)

type commandCredentialsKey struct{}

// WithCommandCredentials binds credentials that admission has already resolved
// from the authorized user and group.
func WithCommandCredentials(ctx context.Context, credentials *syscall.SysProcAttr) context.Context {
	return context.WithValue(ctx, commandCredentialsKey{}, credentials)
}

func CommandCredentialsFromContext(ctx context.Context) *syscall.SysProcAttr {
	credentials, _ := ctx.Value(commandCredentialsKey{}).(*syscall.SysProcAttr)
	return credentials
}
