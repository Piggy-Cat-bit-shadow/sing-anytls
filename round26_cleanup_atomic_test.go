package anytls

import (
	"context"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
)

// An idle-listed session can still carry an active sibling stream. Its old
// idleSince is expired, so cleanup races the sibling's last Close:
//
//	cleanup reads stale timestamp -> Close deletes map + marks fresh timestamp
//	-> cleanup checks hasStreams and sees empty -> closes using stale timestamp.
//
// Both the emptiness check and the timestamp read must be one streamAccess
// snapshot, or the freshly idle session loses its full idle interval.
func TestR26CleanupStaleTimestampWindowWithLastStreamClose(t *testing.T) {
	old := runtime.GOMAXPROCS(0)
	if old < 4 {
		runtime.GOMAXPROCS(4)
	}
	defer runtime.GOMAXPROCS(old)

	const rounds = 500
	for i := 0; i < rounds; i++ {
		client, err := NewClient(ClientOptions{
			Password: "r26-cleanup-race",
			DialOut: func(context.Context) (net.Conn, error) {
				return newPipeConn()
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		client.idleTimeout = 2 * time.Millisecond
		client.idleCheckInterval = time.Hour
		first, err := client.DialContext(context.Background(), r21Destination())
		if err != nil {
			client.Close()
			t.Fatalf("round %d dial: %v", i, err)
		}
		shared := first.(*stream).session
		active, err := shared.openStream(r21Destination())
		if err != nil {
			client.Close()
			t.Fatalf("round %d sibling: %v", i, err)
		}
		if err := first.Close(); err != nil {
			client.Close()
			t.Fatalf("round %d close first: %v", i, err)
		}
		client.access.Lock()
		listed := client.idleSessions.Len()
		client.access.Unlock()
		if listed != 1 {
			client.Close()
			t.Fatalf("round %d not idle-listed: %d", i, listed)
		}
		time.Sleep(4 * time.Millisecond) // old timestamp is past deadline; sibling remains active.

		start := make(chan struct{})
		var wait sync.WaitGroup
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			client.cleanupIdleSessions()
		}()
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			_ = active.Close()
		}()
		close(start)
		wait.Wait()
		if shared.IsClosed() {
			client.Close()
			t.Fatalf("round %d: cleanup expired freshly idle session using pre-finish idleSince", i)
		}
		client.Close()
	}
}
