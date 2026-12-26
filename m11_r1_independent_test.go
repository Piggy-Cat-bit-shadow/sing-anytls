package anytls

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

// Pause an in-progress Conn.Write before forwarding to the actual pipe. This
// models the writer being descheduled after beginDataWriteLocked.
type freshM11GateConn struct {
	net.Conn
	entered, resume, interrupted chan struct{}
	once, interruptOnce          sync.Once
}

func (c *freshM11GateConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.entered); <-c.resume })
	return c.Conn.Write(p)
}

func (c *freshM11GateConn) SetWriteDeadline(d time.Time) error {
	err := c.Conn.SetWriteDeadline(d)
	if !d.IsZero() && !d.After(time.Now()) {
		c.interruptOnce.Do(func() { close(c.interrupted) })
	}
	return err
}

func freshM11Await(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func TestFreshM11CloseDeadlineUpdate(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	conn := &freshM11GateConn{Conn: local, entered: make(chan struct{}), resume: make(chan struct{}), interrupted: make(chan struct{})}
	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(conn.resume) }) }
	defer resume()
	parent, opened := m11Session(t, conn)
	wrote, closed := make(chan error, 1), make(chan error, 1)
	go func() { _, err := opened.Write([]byte("local data")); wrote <- err }()
	freshM11Await(t, conn.entered, "data write entered")
	go func() { closed <- opened.Close() }()
	freshM11Await(t, conn.interrupted, "close deadline interrupt")
	require.NoError(t, opened.SetWriteDeadline(time.Time{}))
	resume()
	start := time.Now()
	select {
	case err := <-closed:
		t.Logf("close returned after concurrent deadline reset in %v: %v", time.Since(start), err)
	case <-time.After(controlFrameWriteTimeout + 500*time.Millisecond):
		require.NoError(t, parent.Close())
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("close hung after fixture teardown")
		}
		select {
		case <-wrote:
		case <-time.After(time.Second):
			t.Fatal("writer hung after fixture teardown")
		}
		t.Fatalf("Close remained blocked for %v after concurrent SetWriteDeadline(zero); fixture teardown released both", time.Since(start))
	}
}

func TestFreshM11HalfCloseFlush(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	conn := &m11RecordedConn{Conn: local, entered: make(chan struct{})}
	parent, opened := m11Session(t, conn)
	wrote, half := make(chan error, 1), make(chan error, 1)
	go func() { _, err := opened.Write([]byte("data")); wrote <- err }()
	freshM11Await(t, conn.entered, "data write")
	go func() { half <- opened.CloseWrite() }()
	select {
	case err := <-half:
		t.Fatalf("CloseWrite returned before data drained: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	require.True(t, conn.deadline().IsZero())
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
	wire := make([]byte, 2*frameOverhead+4)
	_, err := io.ReadFull(peer, wire)
	require.NoError(t, err)
	require.NoError(t, <-wrote)
	require.NoError(t, <-half)
	require.Equal(t, byte(commandPSH), wire[0])
	require.Equal(t, "data", string(wire[frameOverhead:frameOverhead+4]))
	require.Equal(t, byte(commandFIN), wire[frameOverhead+4])
	require.False(t, parent.IsClosed())
	require.True(t, conn.deadline().IsZero())
}

func TestFreshM11SiblingQueuedClose(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	conn := &m11RecordedConn{Conn: local, entered: make(chan struct{})}
	parent, active := m11Session(t, conn)
	sibling := newStream(2, parent)
	sibling.handshakeDone.Store(true)
	parent.streams[2] = sibling
	other := newStream(3, parent)
	other.handshakeDone.Store(true)
	parent.streams[3] = other
	wrote, queued, closed, otherWrote := make(chan error, 1), make(chan error, 1), make(chan error, 1), make(chan error, 1)
	go func() { _, err := active.Write([]byte("active")); wrote <- err }()
	freshM11Await(t, conn.entered, "sibling active write")
	go func() { _, err := sibling.Write([]byte("discard")); queued <- err }()
	go func() { _, err := other.Write([]byte("other")); otherWrote <- err }()
	// Wait until the sibling holds its own write lock, queued behind the active session writer.
	require.Eventually(t, func() bool {
		if sibling.writeAccess.TryLock() {
			sibling.writeAccess.Unlock()
			return false
		}
		return true
	}, time.Second, time.Millisecond)
	go func() { closed <- sibling.Close() }()
	select {
	case err := <-queued:
		require.Error(t, err)
	case <-time.After(time.Second):
		t.Fatal("queued writer not released")
	}
	require.True(t, conn.deadline().IsZero(), "closing another stream changed active writer deadline")
	select {
	case err := <-wrote:
		t.Fatalf("active writer interrupted: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
	wire := make([]byte, 4*frameOverhead+11)
	_, err := io.ReadFull(peer, wire)
	require.NoError(t, err)
	require.NoError(t, <-wrote)
	require.NoError(t, <-otherWrote)
	require.NoError(t, <-closed)
	require.False(t, parent.IsClosed())
	require.True(t, conn.deadline().IsZero())
	require.Equal(t, byte(commandPSH), wire[0])
	require.Equal(t, "active", string(wire[frameOverhead:frameOverhead+6]))
}

func TestFreshM11RetireCancelledCreatorManyWaiters(t *testing.T) {
	established, releaseOld, establishedFresh, releaseFresh := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	var oldOnce, freshOnce sync.Once
	unblockOld := func() { oldOnce.Do(func() { close(releaseOld) }) }
	defer unblockOld()
	unblockFresh := func() { freshOnce.Do(func() { close(releaseFresh) }) }
	defer unblockFresh()
	var calls atomic.Int32
	client, err := NewClient(ClientOptions{Password: "local-review", DialOut: func(context.Context) (net.Conn, error) { return newPipeConn() }, AdmitCreation: func(ctx context.Context, create func(context.Context) error) error {
		call := calls.Add(1)
		err := create(ctx)
		if call == 1 {
			close(established)
			<-releaseOld
		}
		if call == 2 {
			close(establishedFresh)
			<-releaseFresh
		}
		return err
	}})
	require.NoError(t, err)
	defer client.Close()
	dest := M.Socksaddr{Fqdn: "localhost", Port: 80}
	creatorCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	creator := make(chan r21DialResult, 1)
	go func() { c, e := client.DialContext(creatorCtx, dest); creator <- r21DialResult{conn: c, err: e} }()
	freshM11Await(t, established, "old established")
	client.access.Lock()
	oldPending := client.pending
	var old *session
	for s := range client.sessions {
		old = s
	}
	client.access.Unlock()
	require.NotNil(t, old)
	client.RetireSuspect()
	client.RetireSuspect()
	const n = 8
	results := make(chan r21DialResult, n)
	for i := 0; i < n; i++ {
		go func() {
			c, e := client.DialContext(context.Background(), dest)
			results <- r21DialResult{conn: c, err: e}
		}()
	}
	require.Eventually(t, func() bool { return client.PendingCreationWaiters() == n }, time.Second, time.Millisecond)
	cancel()
	select {
	case r := <-creator:
		require.ErrorIs(t, r.err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("creator did not cancel")
	}
	unblockOld()
	freshM11Await(t, establishedFresh, "fresh established")
	require.Eventually(t, func() bool { return client.PendingCreationWaiters() == n-1 && old.IsClosed() }, time.Second, time.Millisecond)
	client.access.Lock()
	interests, claimed, orphan := oldPending.interests, oldPending.claimed, oldPending.session
	client.access.Unlock()
	require.Zero(t, interests)
	require.False(t, claimed)
	require.Nil(t, orphan)
	unblockFresh()
	var fresh *session
	var streams []net.Conn
	for i := 0; i < n; i++ {
		select {
		case r := <-results:
			require.NoError(t, r.err)
			s := r.conn.(*stream).session
			require.NotSame(t, old, s)
			if fresh == nil {
				fresh = s
			}
			require.Same(t, fresh, s)
			streams = append(streams, r.conn)
		case <-time.After(time.Second):
			t.Fatal("waiter hung")
		}
	}
	require.Zero(t, client.PendingCreationWaiters())
	require.EqualValues(t, 2, calls.Load())
	for _, s := range streams {
		require.NoError(t, s.Close())
	}
	reused, e := client.DialContext(context.Background(), dest)
	require.NoError(t, e)
	require.Same(t, fresh, reused.(*stream).session)
	require.NoError(t, reused.Close())
	require.EqualValues(t, 2, calls.Load())
	t.Log("cancelled creator, 8 waiters, repeated retirement, no orphan and fresh session reused")
}
