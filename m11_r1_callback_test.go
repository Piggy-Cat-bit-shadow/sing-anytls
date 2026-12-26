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

type freshM11CallbackConn struct {
	*m11RecordedConn
	writeSucceeded, finishWrite, callbackEntered, finishCallback chan struct{}
	writeOnce, callbackOnce                                      sync.Once
}

func (c *freshM11CallbackConn) Write(p []byte) (int, error) {
	n, err := c.m11RecordedConn.Write(p)
	if err == nil {
		c.writeOnce.Do(func() { close(c.writeSucceeded); <-c.finishWrite })
	}
	return n, err
}
func (c *freshM11CallbackConn) SetWriteDeadline(d time.Time) error {
	if !d.IsZero() && !d.After(time.Now()) {
		c.callbackOnce.Do(func() { close(c.callbackEntered); <-c.finishCallback })
	}
	return c.m11RecordedConn.SetWriteDeadline(d)
}

func TestFreshM11ResetSuccessfulPrologueCallbackRace(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	defer local.Close()
	go io.Copy(io.Discard, peer)
	old := &freshM11CallbackConn{m11RecordedConn: &m11RecordedConn{Conn: local, entered: make(chan struct{})}, writeSucceeded: make(chan struct{}), finishWrite: make(chan struct{}), callbackEntered: make(chan struct{}), finishCallback: make(chan struct{})}
	var writeOnce, callbackOnce sync.Once
	releaseWrite := func() { writeOnce.Do(func() { close(old.finishWrite) }) }
	defer releaseWrite()
	releaseCallback := func() { callbackOnce.Do(func() { close(old.finishCallback) }) }
	defer releaseCallback()
	var calls atomic.Int32
	client, err := NewClient(ClientOptions{Password: "local-review", DialOut: func(context.Context) (net.Conn, error) {
		if calls.Add(1) == 1 {
			return old, nil
		}
		return newPipeConn()
	}})
	require.NoError(t, err)
	defer client.Close()
	dest := M.Socksaddr{Fqdn: "localhost", Port: 80}
	result := make(chan r21DialResult, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { c, e := client.DialContext(ctx, dest); result <- r21DialResult{conn: c, err: e} }()
	freshM11Await(t, old.writeSucceeded, "old prologue written successfully")
	client.access.Lock()
	pending := client.pending
	client.access.Unlock()
	client.Reset()
	freshM11Await(t, old.callbackEntered, "callback started")
	releaseWrite()
	select {
	case <-pending.done:
		t.Fatal("old creation completed before its registered callback settled")
	case <-time.After(80 * time.Millisecond):
	}
	var fresh net.Conn
	select {
	case r := <-result:
		require.NoError(t, r.err)
		fresh = r.conn
		defer fresh.Close()
	case <-time.After(time.Second):
		t.Fatal("fresh creation waited for old callback")
	}
	releaseCallback()
	freshM11Await(t, pending.done, "old completion")
	require.True(t, old.deadline().IsZero(), "old callback rearmed deadline after success cleanup")
	require.ErrorIs(t, pending.err, creationAbandoned)
	require.Nil(t, pending.session)
	_, err = fresh.Write([]byte("fresh"))
	require.NoError(t, err)
	require.EqualValues(t, 2, calls.Load())
	client.access.Lock()
	n := len(client.sessions)
	client.access.Unlock()
	require.Equal(t, 1, n)
	t.Log("success/cancel callback synchronized, abandoned result absent, fresh generation usable")
}
