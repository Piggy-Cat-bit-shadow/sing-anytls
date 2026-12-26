package anytls

import (
	"net"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

func TestIndependentR2ClosedActiveDeadlineVariants(t *testing.T) {
	for _, lazy := range []bool{false, true} {
		name := "write"
		if lazy {
			name = "read-lazy-handshake"
		}
		t.Run(name, func(t *testing.T) {
			local, peer := net.Pipe()
			defer peer.Close()
			recorded := &m11RecordedConn{Conn: local, entered: make(chan struct{})}
			conn := &freshM11GateConn{Conn: recorded, entered: make(chan struct{}), resume: make(chan struct{}), interrupted: make(chan struct{})}
			var resumeOnce sync.Once
			resume := func() { resumeOnce.Do(func() { close(conn.resume) }) }
			defer resume()
			parent, opened := m11Session(t, conn)
			if lazy {
				opened.handshakeDone.Store(false)
				opened.destination = M.Socksaddr{Fqdn: "localhost", Port: 80}
			}
			op, closing := make(chan error, 1), make(chan error, 1)
			go func() {
				if lazy {
					_, err := opened.Read(make([]byte, 1))
					op <- err
				} else {
					_, err := opened.Write([]byte("local"))
					op <- err
				}
			}()
			freshM11Await(t, conn.entered, "socket write gated")
			require.NoError(t, opened.SetDeadline(time.Now().Add(time.Hour)))
			require.True(t, recorded.deadline().After(time.Now()))
			go func() { closing <- opened.Close() }()
			freshM11Await(t, conn.interrupted, "close interrupt installed")
			interrupt := recorded.deadline()
			require.False(t, interrupt.IsZero())
			require.False(t, interrupt.After(time.Now()))
			var setters sync.WaitGroup
			for i := 0; i < 8; i++ {
				setters.Add(1)
				go func() {
					defer setters.Done()
					for j := 0; j < 20; j++ {
						_ = opened.SetReadDeadline(time.Time{})
						_ = opened.SetWriteDeadline(time.Time{})
						_ = opened.SetDeadline(time.Now().Add(time.Hour))
						_ = opened.Close()
					}
				}()
			}
			setters.Wait()
			require.Equal(t, interrupt, recorded.deadline())
			resume()
			select {
			case err := <-op:
				require.Error(t, err)
			case <-time.After(time.Second):
				t.Fatal("operation did not return after close")
			}
			select {
			case <-closing:
			case <-time.After(time.Second):
				t.Fatal("Close did not return")
			}
			require.NoError(t, opened.SetDeadline(time.Now().Add(time.Hour)))
			require.True(t, recorded.deadline().IsZero())
			require.True(t, parent.IsClosed())
		})
	}
}

func TestIndependentR2CloseBeforeLazyWriterRegistration(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	recorded := &m11RecordedConn{Conn: local, entered: make(chan struct{})}
	parent, opened := m11Session(t, recorded)
	delete(parent.streams, opened.id)
	opened.id = 2
	parent.streams[opened.id] = opened
	parent.isClient = true
	opened.handshakeDone.Store(false)
	opened.destination = M.Socksaddr{Fqdn: "localhost", Port: 80}
	parent.timeoutAccess.Lock()
	var unlockOnce sync.Once
	unlock := func() { unlockOnce.Do(parent.timeoutAccess.Unlock) }
	defer unlock()
	done := make(chan error, 1)
	go func() { _, err := opened.Read(make([]byte, 1)); done <- err }()
	require.Eventually(t, func() bool { return len(parent.writeAccess) == 1 }, time.Second, time.Millisecond)
	require.NoError(t, opened.Close())
	require.NoError(t, opened.SetReadDeadline(time.Now()))
	unlock()
	freshM11Await(t, recorded.entered, "lazy writer after Close")
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(500 * time.Millisecond):
		cleared := recorded.deadline().IsZero()
		_ = local.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("teardown failed")
		}
		t.Fatalf("Read still blocked 500ms after Close, socket deadline zero=%v", cleared)
	}
}

func TestIndependentR2PeerClosedWriterDeadline(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	recorded := &m11RecordedConn{Conn: local, entered: make(chan struct{})}
	parent, opened := m11Session(t, recorded)
	sibling := newStream(2, parent)
	sibling.handshakeDone.Store(true)
	parent.streams[sibling.id] = sibling
	done := make(chan error, 1)
	go func() { _, err := opened.Write([]byte("local")); done <- err }()
	freshM11Await(t, recorded.entered, "active writer")
	opened.closeReadByPeer()
	opened.closeReadByPeer()
	freshM11Await(t, opened.done, "peer full close")
	require.False(t, parent.IsClosed())
	require.NoError(t, opened.SetWriteDeadline(time.Now()))
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(500 * time.Millisecond):
		cleared := recorded.deadline().IsZero()
		_ = local.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("teardown failed")
		}
		t.Fatalf("Write still blocked 500ms after peer full close and immediate SetWriteDeadline; socket deadline zero=%v", cleared)
	}
}
