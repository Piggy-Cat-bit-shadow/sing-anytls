package anytls

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A waiter that has claimed the shared session result but has not yet executed
// openStream is active demand. It must count as hasStreams, or CloseIdle /
// RetireSuspect can close the session between claim and openStream.
func TestR24ClaimedWaiterBeforeOpenStreamProtectedFromMaintenance(t *testing.T) {
	for _, action := range []string{"close_idle", "retire_suspect"} {
		t.Run(action, func(t *testing.T) {
			dialer := newBlockingDialer(true)
			client := newCoalescingClient(t, dialer.Dial, nil)

			var claimCalls atomic.Int32
			entered := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			releaseWaiter := func() { releaseOnce.Do(func() { close(release) }) }
			defer releaseWaiter()
			client.sessionClaimHook = func() {
				if claimCalls.Add(1) == 2 {
					close(entered)
					<-release
				}
			}

			results := make(chan r21DialResult, 2)
			for index := 0; index < 2; index++ {
				go func() {
					conn, err := client.DialContext(context.Background(), r21Destination())
					results <- r21DialResult{conn: conn, err: err}
				}()
			}
			select {
			case <-dialer.started:
			case <-time.After(2 * time.Second):
				t.Fatal("shared creation never started")
			}
			require.Eventually(t, func() bool { return client.PendingCreationWaiters() == 1 },
				2*time.Second, time.Millisecond, "second caller did not attach")
			close(dialer.release)
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("second claimant never reached the post-claim hook")
			}

			var first r21DialResult
			select {
			case first = <-results:
			case <-time.After(2 * time.Second):
				t.Fatal("first claimant did not return")
			}
			require.NoError(t, first.err)
			require.NotNil(t, first.conn)
			shared := first.conn.(*stream).session
			require.NoError(t, first.conn.Close())
			client.access.Lock()
			require.Len(t, client.sessions, 1)
			require.Equal(t, 1, client.idleSessions.Len(), "first finished stream should list the shared session")
			client.access.Unlock()

			if action == "close_idle" {
				client.CloseIdleConnections()
			} else {
				client.RetireSuspect()
			}
			require.False(t, shared.IsClosed(),
				"%s closed the session while the second claimant was paused after claim and before openStream", action)

			releaseWaiter()
			var second r21DialResult
			select {
			case second = <-results:
			case <-time.After(2 * time.Second):
				t.Fatal("second claimant did not resume")
			}
			require.NoError(t, second.err,
				"session maintenance cut off a claimed waiter before it could open its stream")
			require.NotNil(t, second.conn)
			require.NoError(t, second.conn.Close())
			if action == "close_idle" {
				client.CloseIdleConnections()
			}
			require.Eventually(t, shared.IsClosed, time.Second, time.Millisecond,
				"session was not reclaimed after its last stream finished")
			client.access.Lock()
			require.Zero(t, len(client.sessions))
			require.Zero(t, client.idleSessions.Len())
			client.access.Unlock()
		})
	}
}

// takeIdleSession now reserves its pending stream open before releasing
// c.access. If another stream finishing re-lists the session, trim must still
// treat that claimed caller as active.
func TestR24TakeIdleReservationSurvivesRelistAndCloseIdle(t *testing.T) {
	client, err := NewClient(ClientOptions{
		Password: "round24-idle-reservation",
		DialOut:  func(context.Context) (net.Conn, error) { return newPipeConn() },
	})
	require.NoError(t, err)
	defer client.Close()

	first, err := client.DialContext(context.Background(), r21Destination())
	require.NoError(t, err)
	shared := first.(*stream).session
	require.NoError(t, first.Close())

	taken := client.takeIdleSession()
	require.Same(t, shared, taken)
	require.True(t, taken.hasStreams(), "takeIdleSession must reserve the pending stream before releasing c.access")
	active, err := taken.openStream(r21Destination())
	require.NoError(t, err)
	require.NoError(t, active.Close())
	client.access.Lock()
	require.Equal(t, 1, client.idleSessions.Len(), "finishing the active stream should re-list the session")
	client.access.Unlock()

	client.CloseIdleConnections()
	require.False(t, taken.IsClosed(), "CloseIdleConnections ignored the reserved idle taker")
	opened, err := taken.openReservedStream(r21Destination())
	require.NoError(t, err)
	require.NotNil(t, opened)
	require.NoError(t, opened.Close())
	client.CloseIdleConnections()
	require.Eventually(t, taken.IsClosed, time.Second, time.Millisecond)
}

// With a session listed while one stream remains active, idleSince used to be
// frozen at the first stream's finish. The last stream could then finish and
// the next cleanup closed the session immediately using the stale timestamp.
func TestR24IdleExpiryRestartsWhenLastStreamFinishes(t *testing.T) {
	client, err := NewClient(ClientOptions{
		Password: "round24-idle-clock",
		DialOut:  func(context.Context) (net.Conn, error) { return newPipeConn() },
	})
	require.NoError(t, err)
	defer client.Close()
	client.idleCheckInterval = 20 * time.Millisecond
	client.idleTimeout = 20 * time.Millisecond

	first, err := client.DialContext(context.Background(), r21Destination())
	require.NoError(t, err)
	shared := first.(*stream).session
	active, err := shared.openStream(r21Destination())
	require.NoError(t, err)
	require.NoError(t, first.Close())
	require.Eventually(t, func() bool {
		client.access.Lock()
		defer client.access.Unlock()
		return client.idleSessions.Len() == 1
	}, time.Second, time.Millisecond)

	// Let the timestamp taken while active stream 2 existed become expired.
	time.Sleep(60 * time.Millisecond)
	require.False(t, shared.IsClosed())
	require.NoError(t, active.Close())
	client.cleanupIdleSessions()
	require.False(t, shared.IsClosed(),
		"the session was closed immediately after its last stream finished using an idleSince from an earlier stream")
	require.Eventually(t, shared.IsClosed, time.Second, time.Millisecond,
		"session did not expire after a fresh idle interval")
}

// DisableReuse means never put a session in the reuse pool; it must not tear
// down other live streams merely because one sibling stream finished.
func TestR24DisableReuseKeepsActiveSiblingsAndClosesAfterLast(t *testing.T) {
	var dials atomic.Int32
	client, err := NewClient(ClientOptions{
		Password:     "round24-disable-reuse",
		DisableReuse: true,
		DialOut: func(context.Context) (net.Conn, error) {
			dials.Add(1)
			return newPipeConn()
		},
	})
	require.NoError(t, err)
	defer client.Close()

	first, err := client.DialContext(context.Background(), r21Destination())
	require.NoError(t, err)
	shared := first.(*stream).session
	sibling, err := shared.openStream(r21Destination())
	require.NoError(t, err)
	require.NoError(t, first.Close())
	require.False(t, shared.IsClosed(), "DisableReuse closed an active sibling stream")
	require.NoError(t, sibling.SetWriteDeadline(time.Now().Add(time.Second)))
	written, err := sibling.Write([]byte("sibling-still-alive"))
	require.NoError(t, err)
	require.Equal(t, len("sibling-still-alive"), written)
	client.access.Lock()
	require.Zero(t, client.idleSessions.Len(), "DisableReuse listed a session for reuse")
	client.access.Unlock()

	require.NoError(t, sibling.Close())
	require.Eventually(t, shared.IsClosed, time.Second, time.Millisecond,
		"DisableReuse session did not close after its last active stream")
	client.access.Lock()
	require.Zero(t, len(client.sessions))
	require.Zero(t, client.idleSessions.Len())
	client.access.Unlock()

	next, err := client.DialContext(context.Background(), r21Destination())
	require.NoError(t, err)
	require.EqualValues(t, 2, dials.Load(), "DialContext reused an already completed session with DisableReuse")
	require.NoError(t, next.Close())
}
