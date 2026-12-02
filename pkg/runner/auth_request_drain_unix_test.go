//go:build linux || darwin

package runner

import (
	"bytes"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthSocketDeniesAfterSingleLargeWrite(t *testing.T) {
	for _, tc := range []struct {
		name       string
		refusePeer bool
	}{
		{name: "oversized"},
		{name: "refused peer", refusePeer: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager := newTestAuthManager()
			if tc.refusePeer {
				manager.peerCreds = nil
			}
			client, server := dialAuthSocket(t)
			require.NoError(t, client.(*net.UnixConn).SetWriteBuffer(4096))
			require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
			go manager.handleSudoRequest(server)

			frame := bytes.Repeat([]byte(" "), 64<<10)
			copy(frame, `{"type":"check_user","username":"`)
			copy(frame[len(frame)-2:], `"}`)
			n, err := client.Write(frame)
			require.NoError(t, err)
			require.Equal(t, len(frame), n)
			reply, err := io.ReadAll(client)
			require.NoError(t, err)
			assertAuthDenial(t, reply)
		})
	}
}

func TestAuthSocketDeniesAtTotalReadLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = client.Close() }()
		go newTestAuthManager().handleSudoRequest(server)
		written := make(chan int)
		go func() {
			n, _ := client.Write(bytes.Repeat([]byte(" "), 2<<20))
			written <- n
		}()

		reply, err := io.ReadAll(client)
		require.NoError(t, err)
		assertAuthDenial(t, reply)
		assert.Equal(t, 1<<20, <-written, "limit includes the initial read")
	})
}

func TestAuthSocketDeniesAtOverallDrainDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer func() { _ = client.Close() }()
		go newTestAuthManager().handleSudoRequest(server)
		_, err := client.Write(bytes.Repeat([]byte(" "), 8193))
		require.NoError(t, err)
		start := time.Now()
		written := make(chan struct{})
		go func() {
			defer close(written)
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
			for range ticker.C {
				if _, err := client.Write([]byte(" ")); err != nil {
					return
				}
			}
		}()

		reply, err := io.ReadAll(client)
		require.NoError(t, err)
		assertAuthDenial(t, reply)
		assert.Equal(t, 2*time.Second, time.Since(start))
		<-written
	})
}
