package anytls

import (
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

// An expired WRITE deadline must not fail a lazy handshake initiated by Read.
func TestR23ReadInitiatedHandshakeIgnoresExpiredWriteDeadline(t *testing.T) {
	clientConn, peerConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = peerConn.Close()
	})
	ready := make(chan struct{})
	parent := &session{
		conn:             clientConn,
		logger:           logger.NOP(),
		writeAccess:      make(chan struct{}, 1),
		streams:          make(map[uint32]*stream),
		done:             make(chan struct{}),
		peerVersionReady: ready,
	}
	parent.peerVersion.Store(protocolVersion)
	opened := newStream(1, parent)
	opened.destination = M.Socksaddr{Fqdn: "r23.example", Port: 443}
	parent.streams[opened.id] = opened
	require.NoError(t, opened.SetWriteDeadline(time.Now().Add(-time.Second)))

	peerDone := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			header := make([]byte, frameOverhead)
			if _, err := io.ReadFull(peerConn, header); err != nil {
				peerDone <- err
				return
			}
			length := int(binary.BigEndian.Uint16(header[5:7]))
			if length > 0 {
				if _, err := io.CopyN(io.Discard, peerConn, int64(length)); err != nil {
					peerDone <- err
					return
				}
			}
		}
		delivered := buf.NewSize(1)
		delivered.Write([]byte{'z'})
		opened.push(delivered)
		peerDone <- nil
	}()

	type readResult struct {
		data []byte
		err  error
	}
	result := make(chan readResult, 1)
	go func() {
		buffer := make([]byte, 1)
		n, err := opened.Read(buffer)
		result <- readResult{data: buffer[:n], err: err}
	}()
	select {
	case got := <-result:
		require.NoError(t, got.err, "Read was failed by an unrelated expired WriteDeadline")
		require.Equal(t, []byte("z"), got.data)
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not complete")
	}
	select {
	case err := <-peerDone:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("peer did not finish")
	}
}

// The opposite direction: Read's deadline must bound the socket write of its
// own lazy handshake, even though the stream has no write deadline.
func TestR23ReadDeadlineBoundsBlockedReadInitiatedHandshake(t *testing.T) {
	parent, _, _ := newHalfCloseStateFixture(t)
	fresh := newStream(2, parent)
	fresh.destination = M.Socksaddr{Fqdn: "r23-read-deadline.example", Port: 443}
	parent.streams[fresh.id] = fresh
	require.NoError(t, fresh.SetReadDeadline(time.Now().Add(120*time.Millisecond)))

	result := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := fresh.Read(make([]byte, 1))
		result <- err
	}()
	select {
	case err := <-result:
		elapsed := time.Since(start)
		require.Error(t, err)
		var netErr net.Error
		require.ErrorAs(t, err, &netErr)
		require.True(t, netErr.Timeout(), "Read returned %v, want timeout", err)
		require.GreaterOrEqual(t, elapsed, 80*time.Millisecond)
		require.Less(t, elapsed, 800*time.Millisecond)
		t.Logf("R23_READ_HANDSHAKE_DEADLINE elapsed=%s error=%v", elapsed, err)
	case <-time.After(800 * time.Millisecond):
		t.Fatal("Read-triggered lazy handshake ignored its own read deadline")
	}
}

// A read deadline set after the lazy handshake is already blocked on the
// shared socket must update that pending socket write (and only a
// read-initiated one), mirroring the write-path active-writer handoff.
func TestR23SetReadDeadlineUpdatesBlockedReadHandshake(t *testing.T) {
	parent, _, _ := newHalfCloseStateFixture(t)
	fresh := newStream(2, parent)
	fresh.destination = M.Socksaddr{Fqdn: "r23-read-active.example", Port: 443}
	parent.streams[fresh.id] = fresh

	result := make(chan error, 1)
	go func() {
		_, err := fresh.Read(make([]byte, 1))
		result <- err
	}()
	require.Eventually(t, func() bool {
		parent.deadlineAccess.Lock()
		defer parent.deadlineAccess.Unlock()
		return parent.activeDataWrite == fresh && parent.activeDataWriteKind == streamDeadlineRead
	}, 2*time.Second, time.Millisecond, "the Read-triggered handshake never became the active socket writer")

	start := time.Now()
	require.NoError(t, fresh.SetReadDeadline(time.Now().Add(120*time.Millisecond)))
	select {
	case err := <-result:
		elapsed := time.Since(start)
		require.Error(t, err)
		var netErr net.Error
		require.ErrorAs(t, err, &netErr)
		require.True(t, netErr.Timeout(), "Read returned %v, want timeout", err)
		require.Less(t, elapsed, 800*time.Millisecond)
		t.Logf("R23_ACTIVE_READ_DEADLINE elapsed=%s error=%v", elapsed, err)
	case <-time.After(800 * time.Millisecond):
		t.Fatal("SetReadDeadline did not update an already blocked Read-triggered lazy handshake")
	}
}

func TestR23ExhaustedIDSessionIsClosedAndNextDialBuildsFreshSession(t *testing.T) {
	var dials atomic.Int32
	client, err := NewClient(ClientOptions{
		Password: "r23-exhausted",
		DialOut: func(context.Context) (net.Conn, error) {
			dials.Add(1)
			return newPipeConn()
		},
	})
	require.NoError(t, err)
	defer client.Close()

	first, err := client.DialContext(context.Background(), r21Destination())
	require.NoError(t, err)
	require.NoError(t, first.Close())

	client.access.Lock()
	require.Len(t, client.sessions, 1)
	require.Equal(t, 1, client.idleSessions.Len())
	var oldSession *session
	for held := range client.sessions {
		oldSession = held
	}
	oldSession.streamID.Store(math.MaxUint32)
	client.access.Unlock()

	second, err := client.DialContext(context.Background(), r21Destination())
	require.NoError(t, err)
	require.NotNil(t, second)
	require.EqualValues(t, 2, dials.Load(), "exhausted session was not replaced by a fresh one")
	require.Eventually(t, oldSession.IsClosed, time.Second, time.Millisecond)
	client.access.Lock()
	require.Len(t, client.sessions, 1)
	for held := range client.sessions {
		require.NotSame(t, oldSession, held)
	}
	client.access.Unlock()
	require.NoError(t, second.Close())
}

// Once a peer FIN has removed the old stream, a locally queued Close from that
// old generation must not emit a stale FIN (even before considering whether a
// new stream could ever own the numeric ID).
func TestR23QueuedOldCloseDoesNotSendFINAfterPeerRemovedStream(t *testing.T) {
	parent, old, peer := newHalfCloseStateFixture(t)
	parent.peerVersion.Store(protocolVersion) // known legacy peer: one FIN removes a stream.

	old.handshakeAccess.Lock()
	closed := make(chan error, 1)
	go func() { closed <- old.Close() }()
	require.Eventually(t, old.doneClosed, time.Second, time.Millisecond)
	require.NoError(t, parent.handleFIN(old.id, 0))
	require.False(t, parent.hasStreams())

	frames := make(chan []byte, 1)
	go func() {
		header := make([]byte, frameOverhead)
		if _, err := io.ReadFull(peer, header); err == nil {
			frames <- header
		}
	}()
	old.handshakeAccess.Unlock()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("old.Close did not finish after the peer had already removed the stream")
	}
	select {
	case header := <-frames:
		t.Fatalf("old.Close emitted a stale frame after peer FIN removed the stream: %v", header)
	case <-time.After(200 * time.Millisecond):
	}
}

// A 65521-byte scheme can name 3172 packet entries; only the summed configured
// maximum across the whole scheme (not just one packet number) is bounded.
func TestR23PaddingSchemeBudgetCoversAllPackets(t *testing.T) {
	var builder strings.Builder
	builder.WriteString("stop=4294967295")
	for packet := 0; packet < 3172; packet++ {
		builder.WriteByte('\n')
		builder.WriteString(strconv.Itoa(packet))
		builder.WriteString("=1048576-1048576")
	}
	scheme := []byte(builder.String())
	require.LessOrEqual(t, len(scheme), math.MaxUint16, "the reproduced multi-packet scheme must fit one UpdatePaddingScheme frame")
	require.Greater(t, len(scheme), 65000)
	factory, err := newPaddingFactory(scheme)
	require.ErrorIs(t, err, ErrPaddingScheme, "the per-packet cap alone left a 3.3GiB multi-packet scheme accepted")
	require.Nil(t, factory)
	t.Logf("R23_PADDING_SCHEME_BUDGET scheme_bytes=%d packed_megabyte_records=3172 rejected=true budget=%d", len(scheme), maxPaddingSchemeBudget)
}

// Two individually valid ranges whose aggregate exceeds one packet's cap used
// to make the whole packet definition silently disappear. Rejecting the scheme
// makes the limit an explicit configuration error.
func TestR23PaddingAggregateRejectsExplicitlyInsteadOfSilentDrop(t *testing.T) {
	factory, err := newPaddingFactory([]byte("stop=8\n1=600000-600000,600000-600000"))
	require.ErrorIs(t, err, ErrPaddingScheme)
	require.Nil(t, factory)

	exact := []byte("stop=8\n1=600000-600000,448576-448576") // 1,048,576 == maxPaddingSize
	factory, err = newPaddingFactory(exact)
	require.NoError(t, err)
	require.NotNil(t, factory)
	sizes := factory.GenerateRecordPayloadSizes(1)
	require.Equal(t, []int{600000, 448576}, sizes)
}
