package runner

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// acceptedAuthSocket tracks the request handler until it completes or hands
// the exact connection to an instance writer. Shutdown never interrupts Read.
type acceptedAuthSocket struct {
	done, handed chan struct{}
	writer       *sudoInstanceWriter // published by closing handed
}

func (s *acceptedAuthSocket) awaitReply() {
	select {
	case <-s.done:
	case <-s.handed:
		<-s.writer.finished
	}
}

// readAuthRequest keeps a fragmented JSON request readable without imposing
// a shutdown deadline. The existing buffer still caps the request size.
func readAuthRequest(reader io.Reader, buf []byte) (int, error) {
	var total int
	for total < len(buf) {
		n, err := reader.Read(buf[total:])
		total += n
		if total == 0 && err != nil {
			return 0, err
		}
		var frame json.RawMessage
		decodeErr := json.NewDecoder(bytes.NewReader(buf[:total])).Decode(&frame)
		if !errors.Is(decodeErr, io.ErrUnexpectedEOF) && !errors.Is(decodeErr, io.EOF) || err != nil {
			return total, nil
		}
	}
	return total, nil
}

// releaseAuthOwner uses the release's lookup for shutdown decisions.
func (am *AuthManager) releaseAuthOwner(pid, parent int, binding sudoPeerBinding, resolve sudoIdentityResolver, releaseSID []func(int) (int, bool)) (*SessionInfo, bool) {
	var sid int
	var sidOK bool
	if len(releaseSID) == 0 {
		id := resolve(pid, parent, binding)
		sid, sidOK, parent = id.sid, id.sidOK, id.parent
	} else {
		sid, sidOK = releaseSID[0](pid)
	}
	am.mu.RLock()
	defer am.mu.RUnlock()
	owner, _ := am.lookupSessionLocked(sid, sidOK, parent)
	return owner, am.blockLocalSudo
}
