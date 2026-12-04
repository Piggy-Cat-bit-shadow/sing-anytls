package test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	anytls "github.com/sagernet/sing-anytls"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// testCommandSYNACK is the rejection frame: a non-empty SYNACK tells the client that the
// server refused the stream, the bytes being the reason.
const (
	testCommandSYNACK      = 7
	testRejectionReason    = "upstream refused"
	testRejectedStreamID   = 1
	testNextStreamID       = 2
	testRejectionTimeout   = 5 * time.Second
	testRejectionPollPause = 10 * time.Millisecond
)

// rejectingSession is the peer's per-connection stream table. It follows the contract
// this peer negotiated: a v3 peer keeps the stream after the client's first FIN (it only
// ended the client's writing direction) and releases it on the second one; a v2 peer
// releases it on the first FIN because FIN closes the whole stream there.
type rejectingSession struct {
	access  sync.Mutex
	streams map[uint32]*rejectingStream
	fins    map[uint32]int
}

type rejectingStream struct {
	// destinationSeen marks the first PSH of a client stream, which carries the target
	// address rather than payload. A v3 peer must not echo it back as data.
	destinationSeen bool
}

func (s *rejectingSession) opened(streamID uint32) {
	s.access.Lock()
	defer s.access.Unlock()
	s.streams[streamID] = &rejectingStream{}
}

// pushed records a PSH and reports whether it carries payload that has to be echoed.
func (s *rejectingSession) pushed(streamID uint32, payload []byte) bool {
	s.access.Lock()
	target := s.streams[streamID]
	if target == nil {
		s.access.Unlock()
		return false
	}
	if !target.destinationSeen {
		target.destinationSeen = true
		s.access.Unlock()
		return false
	}
	s.access.Unlock()
	return len(payload) > 0
}

func (s *rejectingSession) finished(streamID uint32, version int) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.streams[streamID] == nil {
		return
	}
	s.fins[streamID]++
	if version < testHalfCloseProtocolVersion || s.fins[streamID] >= 2 {
		delete(s.streams, streamID)
	}
}

func (s *rejectingSession) openStreams() int {
	s.access.Lock()
	defer s.access.Unlock()
	return len(s.streams)
}

func (s *rejectingSession) finCount(streamID uint32) int {
	s.access.Lock()
	defer s.access.Unlock()
	return s.fins[streamID]
}

// rejectingPeer is a minimal anytls server: it completes the password handshake,
// advertises its protocol version in a server-settings frame, rejects the first stream it
// is asked to open with a non-empty SYNACK, and echoes payload on every later stream. It
// keeps its own stream table so a test can see whether the client released what it
// dropped.
type rejectingPeer struct {
	listener net.Listener
	version  int
	served   sync.WaitGroup

	access   sync.Mutex
	sessions []*rejectingSession
}

func (p *rejectingPeer) stop() {
	p.listener.Close()
	p.served.Wait()
}

func (p *rejectingPeer) addSession() *rejectingSession {
	created := &rejectingSession{
		streams: make(map[uint32]*rejectingStream),
		fins:    make(map[uint32]int),
	}
	p.access.Lock()
	p.sessions = append(p.sessions, created)
	p.access.Unlock()
	return created
}

// firstSession is the session the client under test opened first.
func (p *rejectingPeer) firstSession() *rejectingSession {
	p.access.Lock()
	defer p.access.Unlock()
	if len(p.sessions) == 0 {
		return nil
	}
	return p.sessions[0]
}

func (p *rejectingPeer) openStreams() int {
	first := p.firstSession()
	if first == nil {
		return 0
	}
	return first.openStreams()
}

func (p *rejectingPeer) finCount(streamID uint32) int {
	first := p.firstSession()
	if first == nil {
		return 0
	}
	return first.finCount(streamID)
}

func (p *rejectingPeer) serve(conn net.Conn) {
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
	session := p.addSession()
	settings := "v=" + strconv.Itoa(p.version)
	if err := writeRecordingFrame(conn, testCommandServerSettings, testSettingsFrameStreamID, []byte(settings)); err != nil {
		return
	}
	header := make([]byte, testStreamFrameHeaderSize)
	rejected := false
	for {
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		command := header[0]
		streamID := binary.BigEndian.Uint32(header[1:5])
		length := int(binary.BigEndian.Uint16(header[5:7]))
		var payload []byte
		if length > 0 {
			payload = make([]byte, length)
			if _, err := io.ReadFull(conn, payload); err != nil {
				return
			}
		}
		switch command {
		case 1: // SYN
			session.opened(streamID)
			if !rejected {
				rejected = true
				if err := writeRecordingFrame(conn, testCommandSYNACK, streamID, []byte(testRejectionReason)); err != nil {
					return
				}
			}
		case 2: // PSH
			if session.pushed(streamID, payload) {
				if err := writeRecordingFrame(conn, 2, streamID, payload); err != nil {
					return
				}
			}
		case testCommandFIN:
			session.finished(streamID, p.version)
		}
	}
}

func startRejectingPeer(t *testing.T, version int) (M.Socksaddr, *rejectingPeer) {
	t.Helper()
	listener, err := net.Listen(N.NetworkTCP, "127.0.0.1:0")
	require.NoError(t, err)
	peer := &rejectingPeer{listener: listener, version: version}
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
	t.Cleanup(peer.stop)
	return M.SocksaddrFromNet(listener.Addr()), peer
}

// TestSYNACKRejectionReleasesBothSides is the P2-P01 acceptance test. A non-empty SYNACK
// rejects the stream, and the rejection path used to put a single FIN on the wire. Under
// the negotiated half-close contract that first FIN only ends the client's writing
// direction, so the v3 peer kept the stream half open after the client had already
// dropped it. The rejection must therefore send the full close, and the session must stay
// usable for the next stream.
func TestSYNACKRejectionReleasesBothSides(t *testing.T) {
	t.Parallel()
	server, peer := startRejectingPeer(t, testHalfCloseProtocolVersion)
	var dialed atomic.Int32
	client, err := anytls.NewClient(anytls.ClientOptions{
		Password: testPassword,
		DialOut: func(ctx context.Context) (net.Conn, error) {
			dialed.Add(1)
			return net.Dial(N.NetworkTCP, server.String())
		},
		Logger: testLogger("svc: "),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
	})

	rejected, err := client.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	require.NoError(t, rejected.SetDeadline(time.Now().Add(15*time.Second)))
	_, err = rejected.Read(make([]byte, 1))
	require.Error(t, err, "a non-empty SYNACK must fail the stream")
	require.ErrorContains(t, err, testRejectionReason)

	// Server side: the v3 peer only releases the stream on the notification FIN.
	require.Eventually(t, func() bool { return peer.openStreams() == 0 }, testRejectionTimeout, testRejectionPollPause,
		"the rejection left the peer's stream half open; a v3 peer needs the second FIN")
	require.Equal(t, 2, peer.finCount(testRejectedStreamID))

	// Client side: the rejected stream is gone, so the next stream travels on the same
	// session and the peer serves it.
	next, err := client.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	require.NoError(t, next.SetDeadline(time.Now().Add(15*time.Second)))
	_, err = next.Write([]byte("ping"))
	require.NoError(t, err)
	echo := make([]byte, len("ping"))
	_, err = io.ReadFull(next, echo)
	require.NoError(t, err, "the next stream on the same session must still work")
	require.Equal(t, []byte("ping"), echo)
	require.Equal(t, int32(1), dialed.Load(), "the next stream must reuse the session")
	require.NoError(t, next.Close())
	require.Eventually(t, func() bool { return peer.openStreams() == 0 }, testRejectionTimeout, testRejectionPollPause)

	// And the client's own stream table is back to the baseline: CloseIdleConnections
	// skips a session that still carries a stream, so a leaked stream would keep the
	// session alive and the next dial would reuse it instead of dialing again.
	client.CloseIdleConnections()
	fresh, err := client.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	require.NoError(t, fresh.Close())
	require.Equal(t, int32(2), dialed.Load(), "a stream outlived the rejection and kept the idle session open")
}

// The legacy control: a v2 peer treats FIN as the whole-stream close and never expects
// the repeated FIN. The full-close extension must not leak to it on the rejection path.
func TestSYNACKRejectionAgainstLegacyPeerSendsSingleFIN(t *testing.T) {
	t.Parallel()
	server, peer := startRejectingPeer(t, testProtocolVersion)
	client := newClient(t, server)
	rejected, err := client.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	require.NoError(t, rejected.SetDeadline(time.Now().Add(15*time.Second)))
	_, err = rejected.Read(make([]byte, 1))
	require.Error(t, err)
	require.ErrorContains(t, err, testRejectionReason)
	require.Eventually(t, func() bool { return peer.openStreams() == 0 }, testRejectionTimeout, testRejectionPollPause)
	time.Sleep(100 * time.Millisecond)
	require.Equal(t, 1, peer.finCount(testRejectedStreamID), "the full-close extension leaked to a legacy peer")
}
