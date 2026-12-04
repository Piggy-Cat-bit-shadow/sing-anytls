package test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	anytls "github.com/sagernet/sing-anytls"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// Test-local copies of the wire constants. They are duplicated on purpose: the point of
// this file is to pin the wire contract, so it must not compile against the internal
// constants whose values it is verifying.
const (
	testCommandFIN               = 3  // stream close / EOF mark
	testCommandServerSettings    = 10 // server reports its protocol version
	testProtocolVersion          = 2  // legacy peers: FIN closes the whole stream
	testHalfCloseProtocolVersion = 3  // peers that read FIN as a half-close
	testSettingsFrameStreamID    = 0
	testStreamFrameHeaderSize    = 7
	testHandshakeSize            = 34 // password + padding length
)

// halfCloser is the interface route/conn.go probes for (N.WriteCloser): when a write
// copy of a proxied connection finishes, the consumer half-closes the destination
// through it instead of closing the whole stream.
type halfCloser interface {
	CloseWrite() error
}

// halfCloseHandler answers only after the peer has shut its write direction down. That
// is the request/response shape of regular proxied traffic, and it is exactly the shape
// that the consumer's fallback (a full close) truncates.
type halfCloseHandler struct {
	response []byte
	received chan []byte
}

func (h *halfCloseHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	_ = N.ReportConnHandshakeSuccess(conn, conn)
	request, readErr := io.ReadAll(conn)
	h.received <- request
	if readErr == nil {
		// The peer's FIN only ended its sending direction; this side must still be able
		// to write the response back on the same stream.
		_, _ = conn.Write(h.response)
	}
	conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

func newHalfCloseService(t *testing.T, response []byte) (*anytls.Service, chan []byte) {
	t.Helper()
	handler := &halfCloseHandler{response: response, received: make(chan []byte, 1)}
	service, err := anytls.NewService(testPassword, anytls.ServiceOptions{
		Handler: handler,
		Logger:  testLogger("svc: "),
	})
	require.NoError(t, err)
	return service, handler.received
}

// TestCloseWriteKeepsReadDirectionOpen is the P01 acceptance test: after CloseWrite the
// stream must still deliver the peer's response, and writing again must fail instead of
// leaking bytes past the FIN.
func TestCloseWriteKeepsReadDirectionOpen(t *testing.T) {
	t.Parallel()
	response := []byte("response after half-close")
	service, received := newHalfCloseService(t, response)
	server := startService(t, service)
	client := newClient(t, server)
	conn, err := client.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(15*time.Second)))

	halfClose, isHalfCloser := conn.(halfCloser)
	require.True(t, isHalfCloser, "anytls stream does not expose CloseWrite; the consumer degrades every half-close to a full close")

	request := []byte("request payload")
	_, err = conn.Write(request)
	require.NoError(t, err)
	require.NoError(t, halfClose.CloseWrite())

	got := make([]byte, len(response))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err, "the read direction must stay open after CloseWrite")
	require.Equal(t, response, got)
	require.Equal(t, request, <-received)

	_, err = conn.Write([]byte("after shut down"))
	require.Error(t, err, "a write after CloseWrite must not reach the wire")
}

// A second CloseWrite must be a local no-op: a duplicate FIN would be read by the peer
// as the full-close notification and would tear the response path down.
func TestCloseWriteIsIdempotent(t *testing.T) {
	t.Parallel()
	response := []byte("still here")
	service, received := newHalfCloseService(t, response)
	server := startService(t, service)
	client := newClient(t, server)
	conn, err := client.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(15*time.Second)))

	halfClose, isHalfCloser := conn.(halfCloser)
	require.True(t, isHalfCloser, "anytls stream does not expose CloseWrite")
	_, err = conn.Write([]byte("hello"))
	require.NoError(t, err)
	for range 3 {
		require.NoError(t, halfClose.CloseWrite())
	}
	got := make([]byte, len(response))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err, "a repeated CloseWrite tore the read direction down")
	require.Equal(t, response, got)
	require.Equal(t, []byte("hello"), <-received)

	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
}

// recordingPeer is a peer that completes the password handshake, advertises the
// half-close protocol version in a server-settings frame, and records every frame the
// client sends. It never answers stream frames, so the only frames present are the
// client's own.
type recordingPeer struct {
	listener net.Listener
	version  int
	served   sync.WaitGroup
	access   sync.Mutex
	frames   []recordedFrame
}

func (p *recordingPeer) stop() {
	p.listener.Close()
	p.served.Wait()
}

func (p *recordingPeer) finCount() int {
	p.access.Lock()
	defer p.access.Unlock()
	var count int
	for _, frame := range p.frames {
		if frame.command == testCommandFIN {
			count++
		}
	}
	return count
}

func (p *recordingPeer) serve(conn net.Conn) {
	defer p.served.Done()
	defer conn.Close()
	handshake := make([]byte, testHandshakeSize)
	if _, err := io.ReadFull(conn, handshake); err != nil {
		return
	}
	paddingLen := int(binary.BigEndian.Uint16(handshake[32:34]))
	if paddingLen > 0 {
		if _, err := io.ReadFull(conn, make([]byte, paddingLen)); err != nil {
			return
		}
	}
	settings := "v=" + strconv.Itoa(p.version)
	if err := writeRecordingFrame(conn, testCommandServerSettings, testSettingsFrameStreamID, []byte(settings)); err != nil {
		return
	}
	header := make([]byte, testStreamFrameHeaderSize)
	for {
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		p.access.Lock()
		p.frames = append(p.frames, recordedFrame{command: header[0], streamID: binary.BigEndian.Uint32(header[1:5])})
		p.access.Unlock()
		length := int(binary.BigEndian.Uint16(header[5:7]))
		if length > 0 {
			if _, err := io.ReadFull(conn, make([]byte, length)); err != nil {
				return
			}
		}
	}
}

func writeRecordingFrame(writer io.Writer, command byte, streamID uint32, data []byte) error {
	header := make([]byte, testStreamFrameHeaderSize)
	header[0] = command
	binary.BigEndian.PutUint32(header[1:5], streamID)
	binary.BigEndian.PutUint16(header[5:7], uint16(len(data)))
	if _, err := writer.Write(header); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	_, err := writer.Write(data)
	return err
}

func startRecordingPeer(t *testing.T, version int) (M.Socksaddr, *recordingPeer) {
	t.Helper()
	listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
	require.NoError(t, err)
	peer := &recordingPeer{listener: listener, version: version}
	peer.served.Add(1)
	go func() {
		defer peer.served.Done()
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			peer.served.Add(1)
			go peer.serve(conn)
		}
	}()
	return M.SocksaddrFromNet(listener.Addr()), peer
}

// TestCloseWriteWireSemantics pins the wire contract the peer must be able to rely on:
// exactly one FIN for the (possibly repeated) write shutdown, and one further FIN when
// the stream is fully closed afterwards. No field is added or changed; FIN is the
// existing EOF mark and its repetition is the full-close notification.
func TestCloseWriteWireSemantics(t *testing.T) {
	t.Parallel()
	server, peer := startRecordingPeer(t, testHalfCloseProtocolVersion)
	client := newClient(t, server)
	conn, err := client.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	defer conn.Close()

	halfClose, isHalfCloser := conn.(halfCloser)
	require.True(t, isHalfCloser, "anytls stream does not expose CloseWrite")
	_, err = conn.Write([]byte("payload"))
	require.NoError(t, err)

	require.NoError(t, halfClose.CloseWrite())
	require.NoError(t, halfClose.CloseWrite())
	require.Eventually(t, func() bool { return peer.finCount() == 1 }, 5*time.Second, 10*time.Millisecond,
		"CloseWrite must put exactly one FIN on the wire")

	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool { return peer.finCount() == 2 }, 5*time.Second, 10*time.Millisecond,
		"closing after a half-close must tell the peer the stream is finished")
	require.NoError(t, client.Close())
	peer.stop()
	require.Equal(t, 2, peer.finCount())
}

// A peer that only advertises protocol version 2 treats FIN as a full close and never
// answers one. Keeping the read side open against such a peer would park it forever, so
// CloseWrite must degrade to the full close the peer understands.
func TestCloseWriteAgainstLegacyPeerFallsBackToFullClose(t *testing.T) {
	t.Parallel()
	echo := startTCPEcho(t)
	server := startService(t, newUpstreamService(t, nil))
	client := newClient(t, server)
	conn, err := client.DialContext(context.Background(), echo)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(15*time.Second)))

	halfClose, isHalfCloser := conn.(halfCloser)
	require.True(t, isHalfCloser, "anytls stream does not expose CloseWrite")
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	require.NoError(t, halfClose.CloseWrite())

	_, err = conn.Read(make([]byte, 1))
	require.Error(t, err, "the full-close fallback must not leave the read side parked")
}

// serverHalfCloseHandler stops writing after a short reply and then keeps reading. This
// is the relay side of a proxied connection when its download copy reaches EOF before
// the upload copy does.
type serverHalfCloseHandler struct {
	requestLen int
	reply      []byte
	tail       chan []byte
	finished   chan struct{}
}

func (h *serverHalfCloseHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	_ = N.ReportConnHandshakeSuccess(conn, conn)
	request := make([]byte, h.requestLen)
	_, _ = io.ReadFull(conn, request)
	_, _ = conn.Write(h.reply)
	halfClose, isHalfCloser := conn.(halfCloser)
	if !isHalfCloser {
		conn.Close()
		return
	}
	// The reply is flushed before the FIN: half-closing the write side must not end the
	// reading side, the client's remaining request still has to arrive.
	_ = halfClose.CloseWrite()
	tail, _ := io.ReadAll(conn)
	h.tail <- tail
	conn.Close()
	close(h.finished)
	if onClose != nil {
		onClose(nil)
	}
}

// TestServerCloseWriteKeepsClientWriting is the mirror image of the client-side test:
// after the server half-closes, the client sees EOF on the read side but can still send,
// and the server still receives that data before its own read direction ends.
func TestServerCloseWriteKeepsClientWriting(t *testing.T) {
	t.Parallel()
	handler := &serverHalfCloseHandler{
		requestLen: len("request"),
		reply:      []byte("reply"),
		tail:       make(chan []byte, 1),
		finished:   make(chan struct{}),
	}
	service, err := anytls.NewService(testPassword, anytls.ServiceOptions{
		Handler: handler,
		Logger:  testLogger("svc: "),
	})
	require.NoError(t, err)
	server := startService(t, service)
	client := newClient(t, server)
	conn, err := client.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(15*time.Second)))

	_, err = conn.Write([]byte("request"))
	require.NoError(t, err)
	reply := make([]byte, len(handler.reply))
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, handler.reply, reply)

	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "the server's CloseWrite must end this side's read direction")

	_, err = conn.Write([]byte("after"))
	require.NoError(t, err, "a write after the peer's CloseWrite must still be accepted")
	halfClose, isHalfCloser := conn.(halfCloser)
	require.True(t, isHalfCloser, "anytls stream does not expose CloseWrite")
	require.NoError(t, halfClose.CloseWrite())

	select {
	case tail := <-handler.tail:
		require.Equal(t, []byte("after"), tail, "the server must keep reading after its own CloseWrite")
	case <-time.After(10 * time.Second):
		require.Fail(t, "the server did not receive the data sent after its CloseWrite")
	}
	select {
	case <-handler.finished:
	case <-time.After(10 * time.Second):
		require.Fail(t, "the server-side connection did not finish")
	}
}

// Closing a half-close-aware peer without a prior CloseWrite still has to notify the
// full close, or a peer that is still writing would write into a stream nobody reads.
// FIN is the only notification the protocol has, so it is sent twice.
func TestCloseWithoutCloseWriteNotifiesFullClose(t *testing.T) {
	t.Parallel()
	server, peer := startRecordingPeer(t, testHalfCloseProtocolVersion)
	client := newClient(t, server)
	conn, err := client.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	_, err = conn.Write([]byte("payload"))
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool { return peer.finCount() == 2 }, 5*time.Second, 10*time.Millisecond,
		"a full close must notify the peer with FIN, not only release the local stream")
	require.NoError(t, client.Close())
	peer.stop()
	require.Equal(t, 2, peer.finCount())
}

// A legacy peer must keep seeing exactly one FIN per stream close: the repeated FIN is
// part of the negotiated extension and must never leak to a peer that did not advertise
// it. CloseWrite is the path that settles the version first, so this is where the legacy
// degradation is observable on the wire.
func TestCloseWriteAgainstLegacyPeerSendsSingleFIN(t *testing.T) {
	t.Parallel()
	server, peer := startRecordingPeer(t, testProtocolVersion)
	client := newClient(t, server)
	conn, err := client.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	halfClose, isHalfCloser := conn.(halfCloser)
	require.True(t, isHalfCloser, "anytls stream does not expose CloseWrite")
	_, err = conn.Write([]byte("payload"))
	require.NoError(t, err)
	require.NoError(t, halfClose.CloseWrite())
	require.Eventually(t, func() bool { return peer.finCount() == 1 }, 5*time.Second, 10*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	require.Equal(t, 1, peer.finCount(), "the full-close extension leaked to a legacy peer")
	require.NoError(t, client.Close())
	peer.stop()
}
