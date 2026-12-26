package anytls

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

type m11RecordedConn struct {
	net.Conn
	entered       chan struct{}
	once          sync.Once
	mu            sync.Mutex
	writeDeadline time.Time
}

func (c *m11RecordedConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.entered) })
	return c.Conn.Write(p)
}

func (c *m11RecordedConn) SetWriteDeadline(d time.Time) error {
	c.mu.Lock()
	c.writeDeadline = d
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(d)
}

func (c *m11RecordedConn) deadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeDeadline
}

func m11TCP(t *testing.T) (*m11RecordedConn, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	conn, err := net.Dial("tcp4", listener.Addr().String())
	require.NoError(t, err)
	peer, err := listener.Accept()
	require.NoError(t, err)
	require.NoError(t, conn.(*net.TCPConn).SetWriteBuffer(4096))
	require.NoError(t, peer.(*net.TCPConn).SetReadBuffer(4096))
	t.Cleanup(func() { conn.Close(); peer.Close() })
	return &m11RecordedConn{Conn: conn, entered: make(chan struct{})}, peer
}

func m11Session(t *testing.T, conn net.Conn) (*session, *stream) {
	t.Helper()
	parent := &session{
		conn: conn, logger: logger.NOP(), writeAccess: make(chan struct{}, 1),
		streams: make(map[uint32]*stream), done: make(chan struct{}),
		peerVersionReady: make(chan struct{}),
	}
	parent.setPeerVersion(halfCloseVersion)
	opened := newStream(1, parent)
	opened.handshakeDone.Store(true)
	parent.streams[opened.id] = opened
	t.Cleanup(func() { parent.Close() })
	return parent, opened
}

func m11BlockedWrite(t *testing.T, conn *m11RecordedConn, opened *stream) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		payload := make([]byte, 1<<20)
		for i := 0; i < 128; i++ {
			if _, err := opened.Write(payload); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case <-conn.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("write did not enter socket")
	}
	select {
	case err := <-done:
		t.Fatalf("write already returned: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	return done
}

func TestM11IndependentTCPDeadlineUpdate(t *testing.T) {
	conn, _ := m11TCP(t)
	parent, opened := m11Session(t, conn)
	done := m11BlockedWrite(t, conn, opened)
	require.NoError(t, opened.SetWriteDeadline(time.Now().Add(250*time.Millisecond)))
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, opened.SetWriteDeadline(time.Now().Add(2*time.Second)))
	select {
	case err := <-done:
		t.Fatalf("original deadline was not extended: %v", err)
	case <-time.After(350 * time.Millisecond):
	}
	start := time.Now()
	require.NoError(t, opened.SetWriteDeadline(time.Now().Add(100*time.Millisecond)))
	select {
	case err := <-done:
		var ne net.Error
		require.ErrorAs(t, err, &ne)
		require.True(t, ne.Timeout())
		require.True(t, conn.deadline().IsZero(), "operation left a socket write deadline")
		require.True(t, parent.IsClosed())
		t.Logf("actual TCP write timed out after latest update in %s; deadline cleared", time.Since(start))
	case <-time.After(time.Second):
		t.Fatal("latest deadline failed to unblock actual TCP write")
	}
}

func TestM11IndependentControlDeadlineCleared(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	conn := &m11RecordedConn{Conn: local, entered: make(chan struct{})}
	parent, opened := m11Session(t, conn)
	data := make(chan error, 1)
	go func() { _, err := opened.Write([]byte("data")); data <- err }()
	<-conn.entered
	control := make(chan error, 1)
	go func() { control <- parent.writeFrame(commandHeartResponse, 0, nil) }()
	require.NoError(t, opened.SetWriteDeadline(time.Now().Add(250*time.Millisecond)))
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, opened.SetWriteDeadline(time.Time{}))
	wire := make([]byte, 2*frameOverhead+4)
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
	_, err := io.ReadFull(peer, wire)
	require.NoError(t, err)
	require.NoError(t, <-data)
	require.NoError(t, <-control)
	require.Equal(t, byte(commandPSH), wire[0])
	require.Equal(t, byte(commandHeartResponse), wire[frameOverhead+4])
	require.True(t, conn.deadline().IsZero())
	require.False(t, parent.IsClosed())
	t.Log("queued control frame completed and socket deadline returned to zero")
}

func TestM11IndependentIdleRetireWithLiveWrites(t *testing.T) {
	var calls atomic.Int32
	client, err := NewClient(ClientOptions{
		Password: "local-review", DialOut: func(context.Context) (net.Conn, error) {
			calls.Add(1)
			local, peer := net.Pipe()
			go func() { defer peer.Close(); io.Copy(io.Discard, peer) }()
			return local, nil
		},
	})
	require.NoError(t, err)
	defer client.Close()
	dest := M.Socksaddr{Fqdn: "localhost", Port: 80}
	first, err := client.DialContext(context.Background(), dest)
	require.NoError(t, err)
	old := first.(*stream).session
	require.NoError(t, first.Close())
	a, err := client.DialContext(context.Background(), dest)
	require.NoError(t, err)
	// Establish another live stream in the same session via the pool's reservation API.
	old.reserveStreamOpen()
	b, err := old.openReservedStream(dest)
	require.NoError(t, err)
	old.reserveStreamOpen()
	marker, err := old.openReservedStream(dest)
	require.NoError(t, err)
	require.NoError(t, marker.Close())
	client.access.Lock()
	listed := old.element != nil
	client.access.Unlock()
	require.True(t, listed)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, live := range []net.Conn{a, b} {
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if _, err := c.Write([]byte("local stream data")); err != nil {
					errs <- err
					return
				}
			}
		}(live)
	}
	client.CloseIdleConnections()
	client.RetireSuspect()
	fresh, err := client.DialContext(context.Background(), dest)
	require.NoError(t, err)
	require.NotSame(t, old, fresh.(*stream).session)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.NoError(t, a.Close())
	require.False(t, old.IsClosed())
	require.NoError(t, b.Close())
	require.True(t, old.IsClosed())
	_, err = fresh.Write([]byte("new generation"))
	require.NoError(t, err)
	require.EqualValues(t, 2, calls.Load())
	require.NoError(t, fresh.Close())
	t.Log("both live writers completed; retired session drained; new generation wrote successfully")
}

func TestM11IndependentResetDuringPrologue(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	conn := &m11RecordedConn{Conn: local, entered: make(chan struct{})}
	defer conn.Close()
	var calls atomic.Int32
	client, err := NewClient(ClientOptions{
		Password: "local-review", DialOut: func(context.Context) (net.Conn, error) {
			if calls.Add(1) == 1 {
				return conn, nil
			}
			return newPipeConn()
		},
	})
	require.NoError(t, err)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	done := make(chan r21DialResult, 1)
	go func() {
		c, e := client.DialContext(ctx, M.Socksaddr{Fqdn: "localhost", Port: 80})
		done <- r21DialResult{conn: c, err: e}
	}()
	select {
	case <-conn.entered:
	case <-time.After(time.Second):
		t.Fatal("creation did not enter prologue Write")
	}
	client.access.Lock()
	pending := client.pending
	client.access.Unlock()
	require.NotNil(t, pending)
	client.Reset()
	var fresh net.Conn
	select {
	case result := <-done:
		require.NoError(t, result.err)
		fresh = result.conn
		defer result.conn.Close()
		_, err = result.conn.Write([]byte("new generation"))
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("new generation failed")
	}
	select {
	case <-pending.done:
		t.Log("old prologue creation completed after Reset")
	case <-time.After(500 * time.Millisecond):
		// Release the local fixture explicitly, then verify old pending completes.
		conn.Close()
		select {
		case <-pending.done:
		case <-time.After(time.Second):
			t.Fatal("old creation still blocked after fixture close")
		}
		_, err := fresh.Write([]byte("after abandoned generation cleaned up"))
		require.NoError(t, err)
		t.Fatal("Reset left old prologue write blocked until fixture was closed; new generation remained usable after old cleanup")
	}
}

func TestM11IndependentCloseWithActiveWrite(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	conn := &m11RecordedConn{Conn: local, entered: make(chan struct{})}
	parent, opened := m11Session(t, conn)
	data := make(chan error, 1)
	go func() { _, err := opened.Write([]byte("data")); data <- err }()
	<-conn.entered
	closed := make(chan error, 1)
	go func() { closed <- opened.Close() }()
	select {
	case <-closed:
		t.Log("Close returned within control-frame budget")
	case <-time.After(controlFrameWriteTimeout + 500*time.Millisecond):
		// End the blocked local I/O so both goroutines can settle.
		parent.Close()
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("Close remained blocked after fixture cleanup")
		}
		select {
		case <-data:
		case <-time.After(time.Second):
			t.Fatal("writer remained blocked after fixture cleanup")
		}
		t.Fatal("Close was still waiting after the control-frame budget; explicit fixture close released it")
	}
}

func TestM11IndependentRetireDuringCreationPublication(t *testing.T) {
	established, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	var calls atomic.Int32
	client, err := NewClient(ClientOptions{
		Password: "local-review",
		DialOut:  func(context.Context) (net.Conn, error) { return newPipeConn() },
		AdmitCreation: func(ctx context.Context, create func(context.Context) error) error {
			call := calls.Add(1)
			err := create(ctx)
			if call == 1 {
				close(established)
				<-release
			}
			return err
		},
	})
	require.NoError(t, err)
	defer client.Close()
	defer unblock()
	destination := M.Socksaddr{Fqdn: "localhost", Port: 80}
	dial := func(result chan<- r21DialResult) {
		c, e := client.DialContext(context.Background(), destination)
		result <- r21DialResult{conn: c, err: e}
	}
	first, later := make(chan r21DialResult, 1), make(chan r21DialResult, 1)
	go dial(first)
	select {
	case <-established:
	case <-time.After(time.Second):
		t.Fatal("session did not establish")
	}
	client.RetireSuspect()
	go dial(later)
	deadline := time.Now().Add(time.Second)
	for calls.Load() == 1 && client.PendingCreationWaiters() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	unblock()
	one, two := <-first, <-later
	require.NoError(t, one.err)
	require.NoError(t, two.err)
	defer one.conn.Close()
	defer two.conn.Close()
	old, newer := one.conn.(*stream).session, two.conn.(*stream).session
	if old == newer {
		t.Fatalf("post-boundary demand was handed the already-established retired session; creations=%d", calls.Load())
	}
	t.Log("post-boundary demand received a new session")
}
