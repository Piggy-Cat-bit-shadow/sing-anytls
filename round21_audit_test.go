package anytls

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

type r21DialResult struct {
	conn net.Conn
	err  error
}

type r21GateDialer struct {
	calls     atomic.Int32
	entered   chan struct{}
	release   chan struct{}
	once      sync.Once
	sawCancel atomic.Bool
}

func newR21GateDialer() *r21GateDialer {
	return &r21GateDialer{
		entered: make(chan struct{}, 8),
		release: make(chan struct{}),
	}
}

func (d *r21GateDialer) unblock() {
	d.once.Do(func() { close(d.release) })
}

func (d *r21GateDialer) dial(ctx context.Context) (net.Conn, error) {
	d.calls.Add(1)
	d.entered <- struct{}{}
	select {
	case <-d.release:
		return newPipeConn()
	case <-ctx.Done():
		d.sawCancel.Store(true)
		return nil, ctx.Err()
	}
}

func r21Destination() M.Socksaddr {
	return M.Socksaddr{Fqdn: "round21.example", Port: 443}
}

func r21Client(t *testing.T, dial DialOutFunc) *Client {
	t.Helper()
	client, err := NewClient(ClientOptions{
		Password:           "round21-password",
		DialOut:            dial,
		IdleSessionTimeout: time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// The first caller owns the dial but not the caller's cancellation. Cancelling that
// caller must return its own DialContext promptly without cutting off another waiter.
func TestR21CreatorCancellationReturnsWhileWaiterKeepsCreation(t *testing.T) {
	dialer := newR21GateDialer()
	client := r21Client(t, dialer.dial)
	t.Cleanup(dialer.unblock)

	creatorCtx, cancelCreator := context.WithCancel(context.Background())
	creator := make(chan r21DialResult, 1)
	go func() {
		conn, err := client.DialContext(creatorCtx, r21Destination())
		creator <- r21DialResult{conn: conn, err: err}
	}()
	select {
	case <-dialer.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the creator did not enter the dial")
	}

	waiter := make(chan r21DialResult, 1)
	go func() {
		conn, err := client.DialContext(context.Background(), r21Destination())
		waiter <- r21DialResult{conn: conn, err: err}
	}()
	require.Eventually(t, func() bool { return client.PendingCreationWaiters() == 1 },
		2*time.Second, time.Millisecond, "the second caller did not attach")

	cancelCreator()
	select {
	case result := <-creator:
		require.ErrorIs(t, result.err, context.Canceled)
		require.Nil(t, result.conn)
	case <-time.After(300 * time.Millisecond):
		t.Fatal("the creating caller's cancellation did not return while its dial was blocked")
	}

	dialer.unblock()
	select {
	case result := <-waiter:
		require.NoError(t, result.err, "cancelling the creator cut off the remaining waiter")
		require.NotNil(t, result.conn)
		_ = result.conn.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("the remaining waiter did not receive the shared creation")
	}
	require.EqualValues(t, 1, dialer.calls.Load())
}

// A context already cancelled before DialContext must not perform a new session
// creation (or later hand that caller a live connection).
func TestR21PreCancelledCreatorDoesNotDial(t *testing.T) {
	dialer := newR21GateDialer()
	client := r21Client(t, dialer.dial)
	t.Cleanup(dialer.unblock)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result := make(chan r21DialResult, 1)
	go func() {
		conn, err := client.DialContext(ctx, r21Destination())
		result <- r21DialResult{conn: conn, err: err}
	}()
	select {
	case got := <-result:
		if got.conn != nil {
			_ = got.conn.Close()
		}
		require.ErrorIs(t, got.err, context.Canceled)
	case <-time.After(300 * time.Millisecond):
		t.Fatal("DialContext with an already cancelled context started and joined a new dial")
	}
	require.Zero(t, dialer.calls.Load(), "a pre-cancelled context reached the dialer")
}

func TestR21CancelledSoleCreatorAbandonsTheUnusedCreation(t *testing.T) {
	dialer := newR21GateDialer()
	client := r21Client(t, dialer.dial)
	t.Cleanup(dialer.unblock)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan r21DialResult, 1)
	go func() {
		conn, err := client.DialContext(ctx, r21Destination())
		result <- r21DialResult{conn: conn, err: err}
	}()
	select {
	case <-dialer.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the creator did not enter its dial")
	}
	cancel()
	select {
	case got := <-result:
		if got.conn != nil {
			_ = got.conn.Close()
		}
		require.ErrorIs(t, got.err, context.Canceled)
	case <-time.After(300 * time.Millisecond):
		t.Fatal("cancelling the sole creator did not return")
	}
	require.Eventually(t, dialer.sawCancel.Load, time.Second, time.Millisecond,
		"the unused creation kept its dial/admission alive after every caller left")
	client.access.Lock()
	pending := client.pending
	held := len(client.sessions)
	client.access.Unlock()
	require.Nil(t, pending)
	require.Zero(t, held)
}

func TestR21AllInterestedCallersCancelAbandonsTheSharedCreation(t *testing.T) {
	dialer := newR21GateDialer()
	client := r21Client(t, dialer.dial)
	t.Cleanup(dialer.unblock)

	creatorCtx, cancelCreator := context.WithCancel(context.Background())
	creator := make(chan r21DialResult, 1)
	go func() {
		conn, err := client.DialContext(creatorCtx, r21Destination())
		creator <- r21DialResult{conn: conn, err: err}
	}()
	select {
	case <-dialer.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the creator did not enter its dial")
	}

	waiterCtx, cancelWaiter := context.WithCancel(context.Background())
	waiter := make(chan r21DialResult, 1)
	go func() {
		conn, err := client.DialContext(waiterCtx, r21Destination())
		waiter <- r21DialResult{conn: conn, err: err}
	}()
	require.Eventually(t, func() bool { return client.PendingCreationWaiters() == 1 },
		2*time.Second, time.Millisecond, "the waiter never attached")

	cancelCreator()
	select {
	case got := <-creator:
		require.ErrorIs(t, got.err, context.Canceled)
	case <-time.After(300 * time.Millisecond):
		t.Fatal("the creator did not return after cancellation while a waiter remained")
	}
	require.False(t, dialer.sawCancel.Load(), "the remaining waiter's creation was cancelled")

	cancelWaiter()
	select {
	case got := <-waiter:
		require.ErrorIs(t, got.err, context.Canceled)
	case <-time.After(300 * time.Millisecond):
		t.Fatal("the waiter did not return after cancellation")
	}
	require.Eventually(t, dialer.sawCancel.Load, time.Second, time.Millisecond,
		"the shared creation remained live after every interested caller cancelled")
	client.access.Lock()
	pending := client.pending
	client.access.Unlock()
	require.Nil(t, pending)
	require.EqualValues(t, 1, dialer.calls.Load())

	// The abandoned generation left no lock/pending entry behind: a new demand
	// performs one fresh creation and succeeds.
	dialer.unblock()
	conn, err := client.DialContext(context.Background(), r21Destination())
	require.NoError(t, err)
	require.NotNil(t, conn)
	_ = conn.Close()
	require.EqualValues(t, 2, dialer.calls.Load())
}

type r21LateDialer struct {
	calls     atomic.Int32
	entered   chan struct{}
	release   chan struct{}
	mu        sync.Mutex
	lastConn  net.Conn
	closeOnce sync.Once
}

func newR21LateDialer() *r21LateDialer {
	return &r21LateDialer{
		entered: make(chan struct{}, 4),
		release: make(chan struct{}),
	}
}

func (d *r21LateDialer) unblock() {
	d.closeOnce.Do(func() { close(d.release) })
}

func (d *r21LateDialer) connection() net.Conn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastConn
}

func (d *r21LateDialer) dial(context.Context) (net.Conn, error) {
	d.calls.Add(1)
	d.entered <- struct{}{}
	<-d.release
	clientConn, serverConn := net.Pipe()
	go func() {
		_, _ = io.Copy(io.Discard, serverConn)
		_ = serverConn.Close()
	}()
	d.mu.Lock()
	d.lastConn = clientConn
	d.mu.Unlock()
	return clientConn, nil
}

// A dial/admission callback that ignores cancellation can still finish late and
// return a live connection. If every interested caller has gone, that session
// was never handed out or listed for reuse: it must be removed and closed.
func TestR21LateUncancellableCreationHasNoOrphanSession(t *testing.T) {
	dialer := newR21LateDialer()
	client := r21Client(t, dialer.dial)
	t.Cleanup(dialer.unblock)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan r21DialResult, 1)
	go func() {
		conn, err := client.DialContext(ctx, r21Destination())
		result <- r21DialResult{conn: conn, err: err}
	}()
	select {
	case <-dialer.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the creator did not enter its dial")
	}
	cancel()
	select {
	case got := <-result:
		require.ErrorIs(t, got.err, context.Canceled)
	case <-time.After(300 * time.Millisecond):
		t.Fatal("cancellation waited for a dial that ignores cancellation")
	}
	require.Nil(t, func() *pendingCreation {
		client.access.Lock()
		defer client.access.Unlock()
		return client.pending
	}())

	dialer.unblock()
	require.Eventually(t, func() bool { return dialer.connection() != nil },
		time.Second, time.Millisecond, "the late dial never returned")
	raw := dialer.connection()
	require.Eventually(t, func() bool {
		_, err := raw.Write([]byte("probe-closed"))
		return err != nil
	}, time.Second, time.Millisecond, "the ownerless late session was left open")
	require.Eventually(t, func() bool {
		client.access.Lock()
		defer client.access.Unlock()
		return len(client.sessions) == 0 && client.pending == nil
	}, time.Second, time.Millisecond, "the ownerless late session was left in the pool")
	require.EqualValues(t, 1, dialer.calls.Load())
}

type r21WireFrame struct {
	command byte
	id      uint32
	length  int
}

func r21ReadWireFrame(peer net.Conn) (r21WireFrame, error) {
	var header [frameOverhead]byte
	if _, err := io.ReadFull(peer, header[:]); err != nil {
		return r21WireFrame{}, err
	}
	frame := r21WireFrame{
		command: header[0],
		id:      binary.BigEndian.Uint32(header[1:5]),
		length:  int(binary.BigEndian.Uint16(header[5:7])),
	}
	if frame.length > 0 {
		if _, err := io.CopyN(io.Discard, peer, int64(frame.length)); err != nil {
			return r21WireFrame{}, err
		}
	}
	return frame, nil
}

func r21WaitWriterBlockedOnWriteAccess(t *testing.T) {
	t.Helper()
	trace := make([]byte, 1<<20)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		size := runtime.Stack(trace, true)
		stack := string(trace[:size])
		if strings.Contains(stack, ".(*stream).Write") && strings.Contains(stack, "sync.(*Mutex).Lock") {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the Write caller never reached the stream write lock")
}

// A legacy peer knows only one FIN, so full close uses finishStream directly. That
// branch used to bypass stream.writeAccess: a Write already past checkWrite (blocked
// behind another writer) could reach the wire after Close had sent the FIN. FIN must
// be the last frame emitted for this stream, whether the racing Write wins or loses.
func TestR21LegacyFullCloseNeverPermitsWriteAfterFIN(t *testing.T) {
	parent, opened, peer := newHalfCloseStateFixture(t)
	parent.peerVersion.Store(protocolVersion) // v2: peer is known but does not support half-close.

	frames := make(chan r21WireFrame, 8)
	readErr := make(chan error, 1)
	go func() {
		for {
			frame, err := r21ReadWireFrame(peer)
			if err != nil {
				readErr <- err
				return
			}
			frames <- frame
		}
	}()

	// Hold the stream write lock long enough for another writer to pass checkWrite
	// and block behind it, like a second concurrent Write on this stream would.
	opened.writeAccess.Lock()
	writerDone := make(chan error, 1)
	go func() {
		_, err := opened.Write([]byte("late-after-fin"))
		writerDone <- err
	}()
	r21WaitWriterBlockedOnWriteAccess(t)

	closeDone := make(chan error, 1)
	go func() { closeDone <- opened.Close() }()
	time.Sleep(50 * time.Millisecond)
	opened.writeAccess.Unlock()

	select {
	case err := <-writerDone:
		if err != nil {
			require.ErrorIs(t, err, net.ErrClosed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the racing writer did not finish")
	}
	select {
	case err := <-closeDone:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not finish")
	}

	var observed []r21WireFrame
	idle := time.NewTimer(200 * time.Millisecond)
	defer idle.Stop()
collect:
	for {
		select {
		case frame := <-frames:
			observed = append(observed, frame)
		case <-idle.C:
			break collect
		}
	}
	require.NotEmpty(t, observed, "Close emitted no FIN")
	finIndex := -1
	for index, frame := range observed {
		if frame.command == commandFIN && frame.id == opened.id {
			finIndex = index
			break
		}
	}
	require.NotEqual(t, -1, finIndex, "no FIN for the stream: %+v", observed)
	for _, frame := range observed[finIndex+1:] {
		require.False(t, frame.command == commandPSH && frame.id == opened.id,
			"a Write emitted stream data after the full-close FIN: %+v", observed)
	}
	require.False(t, parent.hasStreams(), "the closed stream was left in the session table")
	select {
	case err := <-readErr:
		require.True(t, errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed), "peer reader ended with %v", err)
	default:
	}
}

type r21TrackedConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *r21TrackedConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

type r21TrackedDialer struct {
	base  *r21GateDialer
	mu    sync.Mutex
	conns []*r21TrackedConn
}

func newR21TrackedDialer() *r21TrackedDialer {
	return &r21TrackedDialer{base: newR21GateDialer()}
}

func (d *r21TrackedDialer) dial(ctx context.Context) (net.Conn, error) {
	raw, err := d.base.dial(ctx)
	if raw == nil {
		return nil, err
	}
	tracked := &r21TrackedConn{Conn: raw}
	d.mu.Lock()
	d.conns = append(d.conns, tracked)
	d.mu.Unlock()
	return tracked, nil
}

func (d *r21TrackedDialer) closedConnections() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	count := 0
	for _, conn := range d.conns {
		if conn.closes.Load() > 0 {
			count++
		}
	}
	return count
}

// A creator cancellation in the middle of a wide burst must not cut off the
// waiters, duplicate the creation, or leave half-closed streams behind after
// the peak. Measure the actual peak and the fallback to zero for several rounds.
func TestR21CreatorCancelBurstReleaseRounds(t *testing.T) {
	const (
		rounds  = 8
		waiters = 63
	)
	for round := 0; round < rounds; round++ {
		dialer := newR21TrackedDialer()
		client := r21Client(t, dialer.dial)
		t.Cleanup(dialer.base.unblock)

		creatorCtx, cancelCreator := context.WithCancel(context.Background())
		creatorResult := make(chan r21DialResult, 1)
		go func() {
			conn, err := client.DialContext(creatorCtx, r21Destination())
			creatorResult <- r21DialResult{conn: conn, err: err}
		}()
		select {
		case <-dialer.base.entered:
		case <-time.After(2 * time.Second):
			t.Fatalf("round %d: creator did not enter the dial", round)
		}

		results := make(chan r21DialResult, waiters)
		for index := 0; index < waiters; index++ {
			go func() {
				conn, err := client.DialContext(context.Background(), r21Destination())
				results <- r21DialResult{conn: conn, err: err}
			}()
		}
		require.Eventually(t, func() bool { return client.PendingCreationWaiters() == waiters },
			3*time.Second, time.Millisecond, "round %d: waiters did not all attach", round)

		cancelCreator()
		select {
		case got := <-creatorResult:
			if got.conn != nil {
				_ = got.conn.Close()
			}
			require.ErrorIs(t, got.err, context.Canceled)
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("round %d: creator cancellation was held by the blocked dial", round)
		}
		require.EqualValues(t, 1, dialer.base.calls.Load(), "round %d: creation was duplicated", round)
		require.False(t, dialer.base.sawCancel.Load(), "round %d: waiters lost the shared creation", round)

		dialer.base.unblock()
		opened := make([]net.Conn, 0, waiters)
		for index := 0; index < waiters; index++ {
			select {
			case got := <-results:
				require.NoError(t, got.err, "round %d waiter %d", round, index)
				require.NotNil(t, got.conn)
				opened = append(opened, got.conn)
			case <-time.After(3 * time.Second):
				t.Fatalf("round %d: only %d/%d waiters received a stream", round, index, waiters)
			}
		}

		client.access.Lock()
		require.Len(t, client.sessions, 1, "round %d: creation count at peak", round)
		var activeSession *session
		for held := range client.sessions {
			activeSession = held
		}
		client.access.Unlock()
		activeSession.streamAccess.RLock()
		peakStreams := len(activeSession.streams)
		activeSession.streamAccess.RUnlock()
		require.Equal(t, waiters, peakStreams, "round %d: streams at peak", round)
		require.Zero(t, client.PendingCreationWaiters(), "round %d: waiter gauge did not settle", round)

		for _, conn := range opened {
			_ = conn.Close()
		}
		require.Eventually(t, func() bool {
			client.access.Lock()
			defer client.access.Unlock()
			return client.pending == nil &&
				len(client.sessions) == 1 &&
				client.idleSessions.Len() == 1 &&
				!activeSession.hasStreams()
		}, 3*time.Second, time.Millisecond,
			"round %d: the drained session did not become idle after peak", round)

		client.CloseIdleConnections()
		require.Eventually(t, func() bool {
			client.access.Lock()
			defer client.access.Unlock()
			return len(client.sessions) == 0 && client.idleSessions.Len() == 0
		}, 3*time.Second, time.Millisecond, "round %d: idle close did not drain the pool", round)
		require.Eventually(t, func() bool { return dialer.closedConnections() == 1 },
			3*time.Second, time.Millisecond, "round %d: underlying connection was not closed", round)
		t.Logf("R21_BURST_ROUND round=%d waiters=%d peak_sessions=1 peak_streams=%d post_close_sessions=0 post_close_idle=0", round, waiters, peakStreams)
	}
	t.Logf("R21_BURST_MEASURED rounds=%d total_streams=%d peak_sessions=1 peak_streams=%d final_sessions=0 final_idle=0", rounds, rounds*waiters, waiters)
}
