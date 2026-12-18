// Package transferio counts bytes that have passed through a transfer.
package transferio

import (
	"context"
	"io"
)

type progressReader struct {
	ctx      context.Context
	src      io.Reader
	progress func(int)
}

func (r progressReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.src.Read(p)
	if n > 0 && r.progress != nil {
		r.progress(n)
	}
	return n, err
}

type progressReaderAt struct {
	ctx      context.Context
	src      io.ReaderAt
	progress func(int)
}

func (r progressReaderAt) ReadAt(p []byte, offset int64) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.src.ReadAt(p, offset)
	if n > 0 && r.progress != nil {
		r.progress(n)
	}
	return n, err
}

type progressWriter struct {
	ctx      context.Context
	dst      io.Writer
	progress func(int)
}

func (w progressWriter) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := w.dst.Write(p)
	if n > 0 && w.progress != nil {
		w.progress(n)
	}
	return n, err
}

// Reader checks cancellation before each read and reports the bytes actually read.
func Reader(ctx context.Context, src io.Reader, progress func(int)) io.Reader {
	if ctx.Done() == nil && progress == nil {
		return src
	}
	return progressReader{ctx: ctx, src: src, progress: progress}
}

// ReaderAt checks cancellation and counts reads from a random-access source.
func ReaderAt(ctx context.Context, src io.ReaderAt, progress func(int)) io.ReaderAt {
	if ctx.Done() == nil && progress == nil {
		return src
	}
	return progressReaderAt{ctx: ctx, src: src, progress: progress}
}

// ReadCloser wraps reads and leaves Close to the underlying stream.
func ReadCloser(ctx context.Context, src io.ReadCloser, progress func(int)) io.ReadCloser {
	return struct {
		io.Reader
		io.Closer
	}{Reader(ctx, src, progress), src}
}

// Writer checks cancellation before each write and reports the bytes actually written.
func Writer(ctx context.Context, dst io.Writer, progress func(int)) io.Writer {
	if ctx.Done() == nil && progress == nil {
		return dst
	}
	return progressWriter{ctx: ctx, dst: dst, progress: progress}
}
