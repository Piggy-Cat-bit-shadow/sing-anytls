package anytls

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestFreshR4ExplicitCloseAfterPeerFinish(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	recorded := &m11RecordedConn{Conn: local, entered: make(chan struct{})}
	parent, opened := m11Session(t, recorded)
	sibling := newStream(2, parent)
	sibling.handshakeDone.Store(true)
	parent.streams[sibling.id] = sibling
	wrote := make(chan error, 1)
	go func() {
		_, err := opened.Write([]byte("data"))
		wrote <- err
	}()
	freshM11Await(t, recorded.entered, "active data write")
	opened.closeReadByPeer()
	opened.closeReadByPeer()
	freshM11Await(t, opened.done, "peer full close")
	require.False(t, parent.IsClosed())
	require.NoError(t, opened.Close())
	require.NoError(t, opened.Close())
	require.NoError(t, opened.SetWriteDeadline(time.Now()))

	select {
	case err := <-wrote:
		require.Error(t, err)
		var ne net.Error
		require.ErrorAs(t, err, &ne)
		require.True(t, ne.Timeout())
	case <-time.After(500 * time.Millisecond):
		zero := recorded.deadline().IsZero()
		alive := !parent.IsClosed()
		require.NoError(t, local.Close())
		select {
		case <-wrote:
		case <-time.After(time.Second):
			t.Fatal("writer failed to finish after fixture cleanup")
		}
		t.Fatalf("active Write remained blocked for 500ms after explicit repeated Close and immediate SetWriteDeadline; socket deadline zero=%v, parent alive=%v", zero, alive)
	}
}

func TestFreshR4PeerFinishSiblingContinues(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	recorded := &m11RecordedConn{Conn: local, entered: make(chan struct{})}
	parent, opened := m11Session(t, recorded)
	sibling := newStream(2, parent)
	sibling.handshakeDone.Store(true)
	parent.streams[sibling.id] = sibling
	wrote := make(chan error, 1)
	go func() {
		_, err := opened.Write([]byte("first"))
		wrote <- err
	}()
	freshM11Await(t, recorded.entered, "active data write")
	opened.closeReadByPeer()
	opened.closeReadByPeer()
	require.False(t, parent.IsClosed())
	require.True(t, recorded.deadline().IsZero())
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
	frame := make([]byte, frameOverhead+5)
	_, err := io.ReadFull(peer, frame)
	require.NoError(t, err)
	require.NoError(t, <-wrote)
	require.Equal(t, "first", string(frame[frameOverhead:]))

	go func() {
		_, err := sibling.Write([]byte("other"))
		wrote <- err
	}()
	_, err = io.ReadFull(peer, frame)
	require.NoError(t, err)
	require.NoError(t, <-wrote)
	require.Equal(t, "other", string(frame[frameOverhead:]))
	require.False(t, parent.IsClosed())
	require.True(t, recorded.deadline().IsZero())
}
