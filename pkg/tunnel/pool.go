package tunnel

import (
	"io"
	"sync"
)

const copyBufferSize = 32 * 1024 // 32KB

var copyBufferPool = sync.Pool{
	New: func() any {
		buf := make([]byte, copyBufferSize)
		return &buf
	},
}

// CopyBuffered performs io.CopyBuffer using pooled buffers.
// This reduces memory allocations and GC pressure.
func CopyBuffered(dst io.Writer, src io.Reader) (written int64, err error) {
	bufPtr := copyBufferPool.Get().(*[]byte)
	defer copyBufferPool.Put(bufPtr)
	return io.CopyBuffer(dst, src, *bufPtr)
}

// CopyRetained is CopyBuffered for a dst that may still read a write's bytes after that write failed,
// as an smux stream does. The buffer of a failed copy is dropped, never reused.
func CopyRetained(dst io.Writer, src io.Reader) (written int64, err error) {
	bufPtr := copyBufferPool.Get().(*[]byte)
	// The structs hide WriteTo and ReadFrom, which would copy through a buffer this function does not own.
	written, err = io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, *bufPtr)
	if err == nil {
		copyBufferPool.Put(bufPtr)
	}
	return written, err
}
