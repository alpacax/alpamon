package utils

import (
	"context"
	"errors"
	"io"
	"os"
)

// Listing a user-controlled directory whole would hold every name in the root agent and put
// the first cancellation check after all of it.
const readdirBatch = 512

// EachName calls fn for every entry in dir, a batch at a time, and stops as soon as ctx is
// done, between entries as well as between batches. fn's error ends the walk and is returned.
func EachName(ctx context.Context, dir *os.File, fn func(name string) error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		names, err := dir.Readdirnames(readdirBatch)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := fn(name); err != nil {
				return err
			}
		}
	}
}
