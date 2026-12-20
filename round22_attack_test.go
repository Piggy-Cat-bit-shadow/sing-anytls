package anytls

import (
	"context"
	"io"
	"math"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

// A stream is a net.Conn: SetWriteDeadline must bound the actual socket write,
// not only the wait to acquire the session write lock. If the peer stops
// reading, a data write otherwise holds writeAccess and blocks forever (or
// until an unrelated control frame burns its 5s lock budget and kills the
// whole session).
func TestR22StreamWriteDeadlineUnblocksBlockedSocketWrite(t *testing.T) {
	_, opened, peer := newHalfCloseStateFixture(t)
	require.NoError(t, opened.SetWriteDeadline(time.Now().Add(120*time.Millisecond)))
	result := make(chan error, 1)
	go func() {
		_, err := opened.Write([]byte("deadline-probe"))
		result <- err
	}()

	select {
	case err := <-result:
		require.Error(t, err)
		var netErr net.Error
		require.ErrorAs(t, err, &netErr)
		require.True(t, netErr.Timeout(), "Write returned a non-timeout error after its deadline: %v", err)
	case <-time.After(600 * time.Millisecond):
		_ = peer.Close()
		<-result
		t.Fatal("Write ignored its expired deadline while the peer had stopped reading")
	}
}

// AnyTLS carries no generation in a frame. Once the one-based uint32 space
// wraps, a numeric ID must never be handed to a second live owner: a late old
// FIN/PSH/SYNACK could not be distinguished from the new stream's frame.
func TestR22StreamIDWrapExhaustsInsteadOfReusingLiveOwner(t *testing.T) {
	parent, first, _ := newHalfCloseStateFixture(t)
	parent.streamID.Store(math.MaxUint32)

	second, err := parent.openStream(M.Socksaddr{Fqdn: "second.example", Port: 443})
	require.ErrorIs(t, err, errStreamIDExhausted)
	require.Nil(t, second)
	third, err := parent.openStream(M.Socksaddr{Fqdn: "third.example", Port: 443})
	require.ErrorIs(t, err, errStreamIDExhausted)
	require.Nil(t, third)
	parent.streamAccess.RLock()
	gotFirst := parent.streams[first.id]
	held := len(parent.streams)
	parent.streamAccess.RUnlock()
	require.Same(t, first, gotFirst, "exhaustion altered the live first stream")
	require.Equal(t, 1, held)
}

func TestR22StreamIDExhaustionLatchesAtLastUsableID(t *testing.T) {
	parent, _, _ := newHalfCloseStateFixture(t)
	parent.streamID.Store(math.MaxUint32 - 1)
	last, err := parent.openStream(M.Socksaddr{Fqdn: "last.example", Port: 443})
	require.NoError(t, err)
	require.Equal(t, uint32(math.MaxUint32), last.id)
	for attempt := 0; attempt < 2; attempt++ {
		next, openErr := parent.openStream(M.Socksaddr{Fqdn: "none.example", Port: 443})
		require.ErrorIs(t, openErr, errStreamIDExhausted)
		require.Nil(t, next)
	}
}

// Once exhausted there is no fresh numeric owner for stale old-generation
// cleanup or late peer frames to collide with.
func TestR22ExhaustedWrapCreatesNoReusableIDVictimForStaleCleanup(t *testing.T) {
	parent, old, _ := newHalfCloseStateFixture(t)
	parent.detachStream(old)
	parent.streamID.Store(math.MaxUint32)
	fresh, err := parent.openStream(M.Socksaddr{Fqdn: "reused-id.example", Port: 443})
	require.ErrorIs(t, err, errStreamIDExhausted)
	require.Nil(t, fresh)
	parent.detachStream(old)
	require.False(t, parent.hasStreams())
}

type r22CountingConn struct {
	writes atomic.Int64
	bytes  atomic.Int64
	closed atomic.Bool
}

type r22Addr string

func (a r22Addr) Network() string { return "r22" }
func (a r22Addr) String() string  { return string(a) }

func (c *r22CountingConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *r22CountingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	c.bytes.Add(int64(len(p)))
	return len(p), nil
}
func (c *r22CountingConn) Close() error                     { c.closed.Store(true); return nil }
func (c *r22CountingConn) LocalAddr() net.Addr              { return r22Addr("local") }
func (c *r22CountingConn) RemoteAddr() net.Addr             { return r22Addr("remote") }
func (c *r22CountingConn) SetDeadline(time.Time) error      { return nil }
func (c *r22CountingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *r22CountingConn) SetWriteDeadline(time.Time) error { return nil }

// A padding scheme is carried by a <=65535-byte frame. maxPaddingSize bounds one
// record, but the aggregate of all ranges for one packet had no bound: a few
// hundred bytes of server-provided scheme produced tens of MiB of padding (and
// proportional allocations) from a one-byte application Write.
func TestR22PaddingAggregateIsBoundedPerPacket(t *testing.T) {
	scheme := []byte("stop=8\n0=30-30\n1=" + strings.TrimSuffix(strings.Repeat("1048576-1048576,", 16), ","))
	require.LessOrEqual(t, len(scheme), math.MaxUint16, "the attack scheme must fit an UpdatePaddingScheme frame")
	factory, err := newPaddingFactory(scheme)
	require.ErrorIs(t, err, ErrPaddingScheme, "aggregate-over-bound packet must be rejected, not silently used or dropped")
	require.Nil(t, factory)
	if err == nil {
		sizes := factory.GenerateRecordPayloadSizes(1)
		aggregate := 0
		for _, size := range sizes {
			if size > 0 {
				aggregate += size
			}
		}

		conn := &r22CountingConn{}
		parent := &session{
			conn:        conn,
			writeAccess: make(chan struct{}, 1),
			streams:     make(map[uint32]*stream),
			done:        make(chan struct{}),
			sendPadding: true,
		}
		padding := &common.TypedValue[*paddingFactory]{}
		padding.Store(factory)
		parent.padding = padding
		writeErr := parent.writePacketLocked([]byte("x"))
		require.NoError(t, writeErr)
		t.Logf("R22_PADDING_AMPLIFICATION scheme_bytes=%d generated_ranges=%d aggregate_bytes=%d wire_bytes=%d writes=%d",
			len(scheme), len(sizes), aggregate, conn.bytes.Load(), conn.writes.Load())
		require.LessOrEqual(t, aggregate, maxPaddingSize,
			"one packet's configured padding aggregate is unbounded (%d bytes from %d scheme bytes)", aggregate, len(scheme))
	}
}

// A DialOut that ignores cancellation can return a live connection after its
// creation was abandoned/cancelled. It must not proceed to write the AnyTLS
// prologue or register a read-loop/session for that old generation.
func TestR22LateDialResultAfterCancelDoesNotWritePrologue(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	conn := &r22CountingConn{}
	client, err := NewClient(ClientOptions{
		Password: "round22-late-prologue",
		DialOut: func(context.Context) (net.Conn, error) {
			close(entered)
			<-release
			return conn, nil
		},
	})
	require.NoError(t, err)
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		opened, dialErr := client.DialContext(ctx, r21Destination())
		if opened != nil {
			_ = opened.Close()
		}
		result <- dialErr
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the dial never started")
	}
	cancel()
	select {
	case dialErr := <-result:
		require.ErrorIs(t, dialErr, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("the cancelled creator did not return")
	}
	close(release)
	require.Eventually(t, conn.closed.Load, 2*time.Second, time.Millisecond,
		"the late old-generation connection was not closed")
	require.Zero(t, conn.writes.Load(), "the late abandoned connection was still written to as a live AnyTLS session")
}
