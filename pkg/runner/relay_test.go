package runner

import (
	"io"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/tunnel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xtaci/smux"
)

type halfCloser interface {
	net.Conn
	CloseWrite() error
}

// tcpPair returns both ends of a loopback TCP connection, which supports CloseWrite.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	serverCh := acceptOne(t, ln)

	client, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	server := <-serverCh
	require.NotNil(t, server)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client.(*net.TCPConn), server.(*net.TCPConn)
}

// readAllWithin reads conn to EOF, failing instead of hanging when the relay never ends it.
func readAllWithin(t *testing.T, conn net.Conn) string {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	data, err := io.ReadAll(conn)
	require.NoError(t, err)
	return string(data)
}

// sendAndHalfClose writes msg from one end, half-closes it, and asserts the other end reads exactly msg.
func sendAndHalfClose(t *testing.T, from halfCloser, to net.Conn, msg string) {
	t.Helper()
	_, err := from.Write([]byte(msg))
	require.NoError(t, err)
	require.NoError(t, from.CloseWrite())
	assert.Equal(t, msg, readAllWithin(t, to))
}

func waitRelayDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not return")
	}
}

// smuxPair returns a stream and its peer over an in-memory session using the tunnel's smux config.
func smuxPair(t *testing.T) (*smux.Stream, *smux.Stream) {
	t.Helper()
	agentConn, serverConn := net.Pipe()
	agentSession, err := smux.Client(agentConn, config.GetSmuxConfig())
	require.NoError(t, err)
	serverSession, err := smux.Server(serverConn, config.GetSmuxConfig())
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = agentSession.Close()
		_ = serverSession.Close()
	})

	peer, err := serverSession.OpenStream()
	require.NoError(t, err)
	stream, err := agentSession.AcceptStream()
	require.NoError(t, err)
	return stream, peer
}

// startClientRelay relays a smux stream to a TCP target, as handleStream does on Windows, and returns
// the stream's peer, the target service's end, and a done channel.
func startClientRelay(t *testing.T, bound time.Duration) (*smux.Stream, *net.TCPConn, <-chan struct{}) {
	t.Helper()
	stream, peer := smuxPair(t)
	agentSide, service := tcpPair(t)
	done := make(chan struct{})
	go func() {
		relayBidirectional(stream, stream, agentSide, agentSide, bound)
		close(done)
	}()
	return peer, service, done
}

// startPipeRelay relays two net.Pipe pairs, whose deadlines follow the synctest clock, and returns
// the peer's end, the target service's end, a done channel, and the relay's cut, set before done closes.
func startPipeRelay(bound time.Duration) (net.Conn, net.Conn, <-chan struct{}, *bool) {
	agentStream, peer := net.Pipe()
	agentTarget, service := net.Pipe()
	done := make(chan struct{})
	cut := new(bool)
	go func() {
		*cut = relayBidirectional(agentStream, agentStream, agentTarget, agentTarget, bound)
		close(done)
	}()
	return peer, service, done, cut
}

func TestCloseWriteSide(t *testing.T) {
	t.Run("tcp conn delivers EOF but keeps read side open", func(t *testing.T) {
		client, server := tcpPair(t)

		closeWriteSide(client)

		// Server sees EOF on read...
		buf := make([]byte, 1)
		_, err := server.Read(buf)
		assert.ErrorIs(t, err, io.EOF)

		// ...but the reverse direction still works.
		_, err = server.Write([]byte("x"))
		require.NoError(t, err)
		n, err := client.Read(buf)
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		assert.Equal(t, byte('x'), buf[0])
	})

	t.Run("conn without CloseWrite is a safe no-op", func(t *testing.T) {
		a, b := net.Pipe()
		defer func() { _ = a.Close() }()
		defer func() { _ = b.Close() }()

		assert.NotPanics(t, func() { closeWriteSide(a) })
	})
}

func TestRelayBidirectionalDeliversResponseAfterStreamHalfCloses(t *testing.T) {
	peer, service, done := startClientRelay(t, time.Minute)

	sendAndHalfClose(t, peer, service, "request")
	sendAndHalfClose(t, service, peer, "response")

	waitRelayDone(t, done)
}

func TestRelayBidirectionalCarriesStreamDataAfterTargetHalfCloses(t *testing.T) {
	peer, service, done := startClientRelay(t, time.Minute)

	sendAndHalfClose(t, service, peer, "banner")
	sendAndHalfClose(t, peer, service, "late")

	waitRelayDone(t, done)
}

// smux pools its channels package-wide, so a smux test cannot run inside a synctest bubble.
func TestRelayBidirectionalClosesBusyTargetAtBoundAfterPeerCloses(t *testing.T) {
	peer, service, done := startClientRelay(t, 200*time.Millisecond)

	require.NoError(t, peer.Close())
	assert.Empty(t, readAllWithin(t, service))

	writeErr := make(chan error, 1)
	go func() {
		chunk := make([]byte, 4096)
		for {
			if _, err := service.Write(chunk); err != nil {
				writeErr <- err
				return
			}
		}
	}()

	waitRelayDone(t, done)
	select {
	case <-writeErr:
	case <-time.After(5 * time.Second):
		t.Fatal("target kept writing after the relay returned")
	}
}

func TestRelayBidirectionalClosesQuietTargetAtBoundAfterPeerCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peer, service, done, cut := startPipeRelay(time.Minute)

		require.NoError(t, peer.Close())
		time.Sleep(time.Minute - time.Millisecond)
		synctest.Wait()
		require.False(t, isClosed(done), "relay closed before its bound")

		time.Sleep(2 * time.Millisecond)
		synctest.Wait()
		require.True(t, isClosed(done), "relay outlived its bound")
		assert.True(t, *cut, "relay must report the cut")
		data, err := io.ReadAll(service)
		require.NoError(t, err)
		assert.Empty(t, data)
	})
}

// stalledConn stands in for a smux v1 stream on a stalled session: a Write already queued ignores
// later deadlines and Close until the session drains.
type stalledConn struct {
	net.Conn
	drained chan struct{}
}

func (c *stalledConn) Write([]byte) (int, error) {
	<-c.drained
	return 0, net.ErrClosed
}

func TestRelayBidirectionalReturnsAtBoundWhileAWriteIsStalled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		agentStream, peer := net.Pipe()
		agentTarget, service := net.Pipe()
		stream := &stalledConn{Conn: agentStream, drained: make(chan struct{})}
		done := make(chan struct{})
		go func() {
			relayBidirectional(stream, stream, agentTarget, agentTarget, time.Minute)
			close(done)
		}()
		go func() { _, _ = service.Write([]byte("response")) }()
		synctest.Wait()

		require.NoError(t, peer.Close())
		time.Sleep(time.Minute + time.Millisecond)
		synctest.Wait()

		require.True(t, isClosed(done), "relay waited past its bound on a stalled write")
		close(stream.drained)
	})
}

func TestRelayBidirectionalKeepsOpenRelayPastBoundUntilADirectionEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peer, service, done, cut := startPipeRelay(time.Minute)

		time.Sleep(2 * time.Minute)
		synctest.Wait()
		require.False(t, isClosed(done), "relay closed while both directions were open")

		go func() { _, _ = peer.Write([]byte("ping")) }()
		buf := make([]byte, 4)
		_, err := io.ReadFull(service, buf)
		require.NoError(t, err)
		assert.Equal(t, "ping", string(buf))

		require.NoError(t, peer.Close())
		time.Sleep(time.Minute - time.Millisecond)
		synctest.Wait()
		require.False(t, isClosed(done), "relay cut the remaining direction before its bound")
		_ = service.Close()
		<-done
		assert.False(t, *cut, "a direction that ended before the bound is not a cut")
	})
}

func TestRelayBidirectionalEndsBothDirectionsOnCopyError(t *testing.T) {
	peer, service, done := startClientRelay(t, time.Hour)

	require.NoError(t, service.SetLinger(0))
	require.NoError(t, service.Close())

	waitRelayDone(t, done)
	assert.Empty(t, readAllWithin(t, peer))
}

type panickingReader struct{}

func (panickingReader) Read([]byte) (int, error) { panic("relay source panicked") }

func TestRelayBidirectionalClosesBothConnsWhenACopyPanics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, aPeer := net.Pipe()
		b, bPeer := net.Pipe()
		defer func() { _ = aPeer.Close() }()
		defer func() { _ = bPeer.Close() }()

		cut := relayBidirectional(a, panickingReader{}, b, b, time.Hour)

		assert.False(t, cut)
		_, err := aPeer.Read(make([]byte, 1))
		assert.ErrorIs(t, err, io.EOF)
		_, err = bPeer.Read(make([]byte, 1))
		assert.ErrorIs(t, err, io.EOF)
	})
}

// heldFrameConn holds the first data frame it is given until release closes, then records its payload.
type heldFrameConn struct {
	net.Conn
	entered, release chan struct{}
	sent             chan string
}

func (c *heldFrameConn) WriteBuffers(v [][]byte) (int, error) {
	if len(v[1]) > 0 {
		close(c.entered)
		<-c.release
		c.sent <- string(v[1])
	}
	return len(v[0]) + len(v[1]), nil
}

func heldStream(t *testing.T) (*heldFrameConn, *smux.Session, *smux.Stream) {
	t.Helper()
	near, far := net.Pipe()
	t.Cleanup(func() { _ = far.Close() })
	conn := &heldFrameConn{Conn: near, entered: make(chan struct{}), release: make(chan struct{}), sent: make(chan string, 1)}
	session, err := smux.Client(conn, config.GetSmuxConfig())
	require.NoError(t, err)
	stream, err := session.OpenStream()
	require.NoError(t, err)
	return conn, session, stream
}

// It pins why the relay copies into a stream with CopyRetained. When it fails after an smux upgrade,
// the send loop no longer reads a write's bytes after Write returned, and CopyBuffered is enough.
func TestSmuxStreamReadsAFailedWriteAfterItReturned(t *testing.T) {
	conn, session, stream := heldStream(t)
	payload := []byte("written")
	failed := make(chan error, 1)
	go func() {
		_, err := stream.Write(payload)
		failed <- err
	}()
	<-conn.entered

	require.NoError(t, session.Close())
	require.Error(t, <-failed)
	copy(payload, "refills")
	close(conn.release)

	assert.Equal(t, "refills", <-conn.sent)
}

func TestRelayKeepsTheBytesOfAFailedStreamWrite(t *testing.T) {
	for range 50 { // the pool may hand out any buffer it holds
		conn, session, stream := heldStream(t)
		local, peer := net.Pipe()
		idle, idleWriter := io.Pipe() // keeps the other direction from ending the relay first
		relayed := make(chan struct{})
		go func() {
			defer close(relayed)
			relayBidirectional(stream, idle, local, struct{ io.Reader }{strings.NewReader("written")}, time.Minute)
		}()
		<-conn.entered

		require.NoError(t, session.Close())
		<-relayed
		for range 8 {
			_, err := tunnel.CopyBuffered(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{strings.NewReader("refills")})
			require.NoError(t, err)
		}
		close(conn.release)

		require.Equal(t, "written", <-conn.sent, "a later copy reused the buffer")
		_ = idleWriter.Close()
		_ = peer.Close()
	}
}
