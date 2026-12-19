package anytls

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func newHalfCloseStateFixture(t *testing.T) (*session, *stream, net.Conn) {
	t.Helper()
	clientConn, peerConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = peerConn.Close()
	})
	ready := make(chan struct{})
	close(ready)
	parent := &session{
		conn:             clientConn,
		logger:           logger.NOP(),
		writeAccess:      make(chan struct{}, 1),
		streams:          make(map[uint32]*stream),
		done:             make(chan struct{}),
		peerVersionReady: ready,
	}
	parent.peerVersion.Store(halfCloseVersion)
	opened := newStream(1, parent)
	opened.handshakeDone.Store(true)
	opened.session = parent
	parent.streams[opened.id] = opened
	return parent, opened, peerConn
}

func readOneFIN(t *testing.T, peer net.Conn) <-chan byte {
	t.Helper()
	result := make(chan byte, 1)
	go func() {
		header := make([]byte, frameOverhead)
		if _, err := io.ReadFull(peer, header); err != nil {
			result <- 0
			return
		}
		result <- header[0]
	}()
	t.Cleanup(func() {
		_ = peer.SetReadDeadline(time.Now())
	})
	return result
}

func (s *stream) doneClosed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// The peer sends its FIN first. closeReadByPeer can only finish the read half
// because our write half is still open. When CloseWrite then sends our FIN,
// both directions are shut and the stream must leave the session table at
// once, without waiting for another frame the peer has no reason to send.
func TestCloseWriteAfterPeerFINDetachesTheFinishedStream(t *testing.T) {
	parent, opened, peer := newHalfCloseStateFixture(t)
	opened.closeReadByPeer()
	require.False(t, opened.doneClosed(), "the write direction is still open")
	require.True(t, parent.hasStreams())

	fin := readOneFIN(t, peer)
	require.NoError(t, opened.CloseWrite())
	require.EqualValues(t, commandFIN, <-fin)
	require.False(t, parent.hasStreams(), "both FINs were exchanged; the stream stayed in the session")
	require.Eventually(t, opened.doneClosed, time.Second, time.Millisecond,
		"completed stream never closed its local lifetime")
}

// The opposite arrival order is the already-supported path and is kept here
// so the two orders share the same terminal postcondition.
func TestPeerFINAfterCloseWriteDetachesTheFinishedStream(t *testing.T) {
	parent, opened, peer := newHalfCloseStateFixture(t)
	fin := readOneFIN(t, peer)
	require.NoError(t, opened.CloseWrite())
	require.EqualValues(t, commandFIN, <-fin)
	require.True(t, parent.hasStreams(), "only the write direction has shut down")
	require.False(t, opened.doneClosed())

	opened.closeReadByPeer()
	require.False(t, parent.hasStreams())
	require.True(t, opened.doneClosed())
}
