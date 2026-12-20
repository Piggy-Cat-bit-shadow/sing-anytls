package anytls

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The historical half-close tests pin the two FIN arrival orders. This sweep adds
// the concurrent interleaving the fixed states must also survive: local
// CloseWrite, local full Close, a peer FIN, and a data Write race through the same
// stream. Whatever wins, the stream must finish, leave the session, and never put
// data for it on the wire after the first local FIN.
func TestR21ConcurrentHalfCloseClosePeerFINAndWriteSweep(t *testing.T) {
	const iterations = 120
	for iteration := 0; iteration < iterations; iteration++ {
		parent, opened, peer := newHalfCloseStateFixture(t)
		frames := make(chan r21WireFrame, 16)
		readerDone := make(chan struct{})
		go func() {
			defer close(readerDone)
			for {
				frame, err := r21ReadWireFrame(peer)
				if err != nil {
					return
				}
				frames <- frame
			}
		}()

		start := make(chan struct{})
		var callers sync.WaitGroup
		callers.Add(4)
		go func() {
			defer callers.Done()
			<-start
			_ = opened.CloseWrite()
		}()
		go func() {
			defer callers.Done()
			<-start
			_ = opened.Close()
		}()
		go func() {
			defer callers.Done()
			<-start
			opened.closeReadByPeer()
		}()
		go func() {
			defer callers.Done()
			<-start
			if iteration%3 != 0 {
				_, _ = opened.Write([]byte("round21-interleaving"))
			}
		}()
		close(start)
		finished := make(chan struct{})
		go func() {
			callers.Wait()
			close(finished)
		}()
		select {
		case <-finished:
		case <-time.After(3 * time.Second):
			t.Fatalf("iteration %d: concurrent half-close operations deadlocked", iteration)
		}

		select {
		case <-opened.done:
		default:
			t.Fatalf("iteration %d: both FIN directions closed but stream.done is still open", iteration)
		}
		require.False(t, parent.hasStreams(), "iteration %d: finished stream stayed in the session", iteration)

		// Every net.Pipe write has returned, so its peer-side reader has consumed
		// the bytes. Give its channel handoff a scheduling turn, then inspect all
		// frames emitted for this stream.
		time.Sleep(2 * time.Millisecond)
		sawFIN := false
		for {
			select {
			case frame := <-frames:
				if frame.id != opened.id {
					continue
				}
				if sawFIN {
					require.NotEqual(t, byte(commandPSH), frame.command,
						"iteration %d: data emitted after local FIN: %+v", iteration, frame)
				}
				if frame.command == commandFIN {
					sawFIN = true
				}
			default:
				goto drained
			}
		}
	drained:
		_ = peer.Close()
		_ = parent.conn.Close()
		select {
		case <-readerDone:
		case <-time.After(time.Second):
			t.Fatalf("iteration %d: wire reader did not stop", iteration)
		}
	}
}
