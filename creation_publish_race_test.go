package anytls

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// Reset used to be able to clear c.pending after the creator had checked and
// cleared it but before the creator wrote the result and closed done. The
// completed session then escaped into a generation Reset had already dropped.
// The clearing and publication are one critical section; this test holds the
// creator inside it and proves Reset cannot complete until publication is
// atomic with the ownership decision.
func TestResetCannotInterleaveBetweenPendingClearAndPublication(t *testing.T) {
	client := newResetClient(t, func(context.Context) (net.Conn, error) {
		return newPipeConn()
	})
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseHook := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseHook) // registered after newResetClient, so runs before client.Close
	client.creationPublishHook = func() {
		close(entered)
		<-release
	}

	dialDone := make(chan error, 1)
	go func() {
		conn, err := client.DialContext(context.Background(), resetDestination())
		if conn != nil {
			_ = conn.Close()
		}
		dialDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("the creator never reached the publication boundary")
	}

	resetDone := make(chan struct{})
	go func() {
		client.Reset()
		close(resetDone)
	}()
	select {
	case <-resetDone:
		releaseHook()
		t.Fatal("Reset completed in an unlocked gap between clearing pending and publishing the result")
	case <-time.After(150 * time.Millisecond):
	}

	releaseHook()
	select {
	case <-dialDone:
	case <-time.After(3 * time.Second):
		t.Fatal("the creator did not return after publication")
	}
	select {
	case <-resetDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Reset did not complete after the atomic publication section")
	}
}
